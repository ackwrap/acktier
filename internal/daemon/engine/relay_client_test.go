package engine

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/server/relay"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestCenterRelayReconnectsAfterClosingCurrent(t *testing.T) {
	key := types.PublicKey{1}
	relayServer := relay.NewServer(func(node types.PublicKey, token string) bool {
		return node == key && token == "test-token"
	}, false)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Errorf("upgrade relay: %v", err)
			return
		}
		defer conn.Close()
		if _, err := rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: acktier-relay\r\n\r\n"); err != nil {
			return
		}
		if err := rw.Flush(); err != nil {
			return
		}
		relayServer.ServeConn(conn)
	}))
	t.Cleanup(server.Close)

	client := NewRelayClient(nil, key, nil)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		client.Run(ctx, strings.TrimPrefix(server.URL, "http://"), "test-token", RelayTLSConfig{})
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	waitForRTT := func(stage string) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if client.Connected() && client.RTTMillis() > 0 {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("relay did not connect and measure RTT %s", stage)
	}
	waitForRTT("on startup")
	client.CloseCurrent()
	waitForRTT("after closing the connection")
}

func TestCenterRelaySignalingClientSkipsData(t *testing.T) {
	a, b := types.PublicKey{1}, types.PublicKey{2}
	client, server := net.Pipe()
	t.Cleanup(func() { _ = server.Close() })
	_ = server.SetReadDeadline(time.Now().Add(3 * time.Second))

	rc := NewRelayClient(nil, a, nil)
	rc.conn = &relayConnection{Conn: client, mode: centerRelaySignalingOnly}
	rc.mode.Store(centerRelaySignalingOnly)
	t.Cleanup(rc.CloseCurrent)
	if !rc.Connected() || rc.canRelayData() {
		t.Fatal("signaling connection must be connected and unavailable for data")
	}
	engine := &Engine{relayCli: rc}
	if _, _, ok := engine.estimateCenterRelayCostMs(nil); ok {
		t.Fatal("signaling-only center was considered a data path")
	}

	signal := protocol.EncodeHandshakePacket(protocol.PacketHandshakeInit, a, types.PublicKey{3}, time.Now().UnixNano(), make([]byte, 32))
	data := protocol.EncodeDataPacket(a, 1, make([]byte, 32))
	type sendResult struct {
		n   int
		err error
	}
	result := make(chan sendResult, 1)
	go func() {
		n, err := rc.SendBatch(b, [][]byte{signal, data, signal})
		rc.CloseCurrent()
		result <- sendResult{n, err}
	}()

	frame, err := protocol.ReadFrame(server)
	if err != nil {
		t.Fatalf("read signaling prefix: %v", err)
	}
	_, src, dst, inner, err := protocol.DecodeRelayForward(frame)
	if err != nil || src != a || dst != b || !bytes.Equal(inner, signal) {
		t.Fatalf("unexpected signaling prefix, err=%v", err)
	}
	if _, err := protocol.ReadFrame(server); !errors.Is(err, io.EOF) {
		t.Fatalf("wrote additional frames after the signaling prefix: %v", err)
	}
	got := <-result
	if got.n != 1 || !errors.Is(got.err, errRelayDataDisabled) {
		t.Fatalf("sent %d frames with err=%v, want one frame and relay data disabled", got.n, got.err)
	}
}
