package engine

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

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
