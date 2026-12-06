package engine

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/server/control"
	"github.com/ackwrap/acktier/internal/server/relay"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestRelayClientWebSocketAndLegacyBackwardsCompat(t *testing.T) {
	st, err := store.NewFileStore("")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctrl := control.NewServer(control.Config{
		PublicHost: "127.0.0.1",
		RelayAddr:  "127.0.0.1:0",
	}, st)
	ts := httptest.NewServer(ctrl.Handler())
	defer ts.Close()
	relayAddr := strings.TrimPrefix(ts.URL, "http://")

	// Register two nodes on the control server to obtain valid relay tokens.
	pak, err := st.CreatePreAuthKey("ws-test", true, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var keyA, keyB types.PublicKey
	keyA[0], keyB[0] = 0x11, 0x22
	regNode := func(key types.PublicKey, name string) string {
		t.Helper()
		body, _ := json.Marshal(types.RegisterRequest{
			AuthKey:    pak.Key,
			MachineKey: key,
			NodeKey:    key,
			Hostname:   name,
		})
		resp, err := http.Post(ts.URL+"/api/v1/node/register", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out types.RegisterResponse
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		if out.NodeToken == "" {
			t.Fatalf("empty NodeToken for %s (status=%d)", name, resp.StatusCode)
		}
		return out.NodeToken
	}
	tokenA := regNode(keyA, "node-a")
	tokenB := regNode(keyB, "node-b")

	// 1. New RelayClient -> New control.Server upgrades via standard RFC 6455 WebSocket
	// and delivers encrypted relay frames end-to-end.
	gotCh := make(chan []byte, 4)
	cliA := NewRelayClient(nil, keyA, func(src types.PublicKey, inner []byte) {
		if src == keyB {
			gotCh <- bytes.Clone(inner)
		}
	})
	cliB := NewRelayClient(nil, keyB, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go cliA.Run(ctx, relayAddr, tokenA, RelayTLSConfig{})
	go cliB.Run(ctx, relayAddr, tokenB, RelayTLSConfig{})

	waitConnected := func(name string, c *RelayClient) {
		t.Helper()
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			if c.Connected() {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("%s did not connect to WebSocket /relay", name)
	}
	waitConnected("cliA", cliA)
	waitConnected("cliB", cliB)
	if cliA.prefersLegacyUpgrade(relayAddr) || cliB.prefersLegacyUpgrade(relayAddr) {
		t.Fatal("expected new server to negotiate standard WebSocket without legacy fallback")
	}

	payload := []byte("hello-over-standard-rfc6455-websocket-relay")
	if err := cliB.Send(keyA, payload); err != nil {
		t.Fatalf("cliB.SendPacket over WebSocket failed: %v", err)
	}
	select {
	case got := <-gotCh:
		if !bytes.Equal(got, payload) {
			t.Fatalf("payload mismatch: got %q want %q", got, payload)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for WebSocket relayed packet")
	}

	// 2. Old legacy client sending Upgrade: acktier-relay -> New control.Server still succeeds!
	legacyConn, err := net.DialTimeout("tcp", relayAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer legacyConn.Close()
	_ = legacyConn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := fmt.Fprintf(legacyConn, "GET /relay HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: acktier-relay\r\n\r\n", relayAddr); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(legacyConn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101") {
		t.Fatalf("legacy acktier-relay upgrade failed on new server: status=%q err=%v", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	if err := protocol.WriteFrame(legacyConn, protocol.EncodeRelayBind(keyB, tokenB)); err != nil {
		t.Fatal(err)
	}
	ackFrame, err := protocol.ReadFrame(br)
	if err != nil {
		t.Fatal(err)
	}
	if ok, msg, err := protocol.DecodeRelayBindAck(ackFrame); err != nil || !ok {
		t.Fatalf("legacy bind ack failed: ok=%v msg=%q err=%v", ok, msg, err)
	}
}

func TestRelayClientFallsBackToLegacyServerAutomatically(t *testing.T) {
	// Simulates an OLD acktier-server that rejects Upgrade: websocket with 426
	// and only accepts Upgrade: acktier-relay.
	var keyA, keyB types.PublicKey
	keyA[0], keyB[0] = 0x33, 0x44
	relaySrv := relay.NewServer(func(nk types.PublicKey, tok string) bool {
		return tok == "secret-tok"
	}, false)

	var wsRejects, legacyAccepts atomic.Int32
	legacyTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "acktier-relay") {
			wsRejects.Add(1)
			http.Error(w, "expected Upgrade: acktier-relay", http.StatusUpgradeRequired)
			return
		}
		legacyAccepts.Add(1)
		hj := w.(http.Hijacker)
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: acktier-relay\r\nConnection: Upgrade\r\n\r\n")
		_ = rw.Flush()
		relaySrv.ServeConn(conn)
	}))
	defer legacyTS.Close()
	addr := strings.TrimPrefix(legacyTS.URL, "http://")

	gotCh := make(chan []byte, 4)
	cliA := NewRelayClient(nil, keyA, func(src types.PublicKey, inner []byte) {
		if src == keyB {
			gotCh <- bytes.Clone(inner)
		}
	})
	cliB := NewRelayClient(nil, keyB, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go cliA.Run(ctx, addr, "secret-tok", RelayTLSConfig{})
	go cliB.Run(ctx, addr, "secret-tok", RelayTLSConfig{})

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if cliA.Connected() && cliB.Connected() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !cliA.Connected() || !cliB.Connected() {
		t.Fatal("expected automatic fallback to legacy acktier-relay to connect")
	}
	if wsRejects.Load() == 0 || legacyAccepts.Load() < 2 {
		t.Fatalf("expected WS 426 rejection followed by legacy accept; wsRejects=%d legacyAccepts=%d", wsRejects.Load(), legacyAccepts.Load())
	}

	want := []byte("hello-via-automatic-legacy-fallback")
	if err := cliB.Send(keyA, want); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-gotCh:
		if !bytes.Equal(got, want) {
			t.Fatalf("payload mismatch: got %q want %q", got, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for legacy fallback relayed packet")
	}
}
