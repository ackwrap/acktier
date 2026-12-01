package relay

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestRelaySendQueueByteBudget(t *testing.T) {
	sess := &clientSession{sendCh: make(chan queuedFrame, relaySendQueueCap), done: make(chan struct{})}
	frame := make([]byte, protocol.MaxFrameSize)
	count := relaySendQueueBytes / len(frame)
	for i := range count {
		if !sess.enqueue(queuedFrame{data: frame}) {
			t.Fatalf("dropped frame %d before reaching the byte budget", i)
		}
	}

	if sess.enqueue(queuedFrame{data: frame}) {
		t.Fatal("accepted a frame over the byte budget despite remaining slots")
	}
	if got := sess.queuedBytes.Load(); got != int64(count*len(frame)) {
		t.Fatalf("rejected frame left a reservation: %d bytes", got)
	}
}

func TestRelaySendQueueChargesPooledBufferSize(t *testing.T) {
	sess := &clientSession{sendCh: make(chan queuedFrame, relaySendQueueCap), done: make(chan struct{})}
	pb := relayFrameBufPool.Get().(*[relayFramePoolSize]byte)
	qf := queuedFrame{data: pb[:100], poolBuf: pb}
	if !sess.enqueue(qf) {
		t.Fatal("failed to enqueue pooled frame")
	}
	if got := sess.queuedBytes.Load(); got != relayFramePoolSize {
		t.Fatalf("queuedBytes=%d, want %d (actual pooled buffer size)", got, relayFramePoolSize)
	}
	// Clean up returned pooled frame.
	gotQF := <-sess.sendCh
	gotQF.release()
}

func TestCenterRelaySessionCacheDoesNotDropFirstFrameOnReconnect(t *testing.T) {
	srv := NewServer(nil, false)
	var keyA, keyB types.PublicKey
	keyA[0] = 1
	keyB[0] = 2

	connA := bindRelayTestClient(t, srv, keyA, "ok")
	connB1 := bindRelayTestClient(t, srv, keyB, "ok")

	// Warm A's destination session cache by forwarding one frame to B1.
	warm := protocol.EncodeRelayForward(protocol.DefaultHopTTL, keyA, keyB, []byte("warm-1"))
	if err := protocol.WriteFrame(connA, warm); err != nil {
		t.Fatalf("write warm frame: %v", err)
	}
	gotWarm, err := protocol.ReadFrame(connB1)
	if err != nil {
		t.Fatalf("read warm frame: %v", err)
	}
	_, _, _, innerWarm, err := protocol.DecodeRelayForward(gotWarm)
	if err != nil || !bytes.Equal(innerWarm, []byte("warm-1")) {
		t.Fatalf("unexpected warm frame: %q err=%v", innerWarm, err)
	}

	// Reconnect B with a fresh session (replaces B1 and increments sessionGen).
	connB2 := bindRelayTestClient(t, srv, keyB, "ok")

	// Immediately send two frames from A; the very first post-reconnect frame must arrive at B2.
	firstPayload := []byte("first-after-reconnect")
	secondPayload := []byte("second-after-reconnect")
	if err := protocol.WriteFrame(connA, protocol.EncodeRelayForward(protocol.DefaultHopTTL, keyA, keyB, firstPayload)); err != nil {
		t.Fatalf("write first frame: %v", err)
	}
	if err := protocol.WriteFrame(connA, protocol.EncodeRelayForward(protocol.DefaultHopTTL, keyA, keyB, secondPayload)); err != nil {
		t.Fatalf("write second frame: %v", err)
	}

	_ = connB2.SetReadDeadline(time.Now().Add(2 * time.Second))
	got1, err := protocol.ReadFrame(connB2)
	if err != nil {
		t.Fatalf("read first post-reconnect frame: %v", err)
	}
	_, _, _, inner1, err := protocol.DecodeRelayForward(got1)
	if err != nil || !bytes.Equal(inner1, firstPayload) {
		t.Fatalf("first post-reconnect frame mismatch: got %q want %q (err=%v)", inner1, firstPayload, err)
	}
	got2, err := protocol.ReadFrame(connB2)
	if err != nil {
		t.Fatalf("read second post-reconnect frame: %v", err)
	}
	_, _, _, inner2, err := protocol.DecodeRelayForward(got2)
	if err != nil || !bytes.Equal(inner2, secondPayload) {
		t.Fatalf("second post-reconnect frame mismatch: got %q want %q (err=%v)", inner2, secondPayload, err)
	}
}

func bindRelayTestClient(t *testing.T, srv *Server, key types.PublicKey, wantMessage string) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	go srv.ServeConn(server)
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	if err := protocol.WriteFrame(client, protocol.EncodeRelayBind(key, "tok")); err != nil {
		t.Fatalf("write bind: %v", err)
	}
	ack, err := protocol.ReadFrame(client)
	if err != nil {
		t.Fatalf("read bind ack: %v", err)
	}
	ok, msg, err := protocol.DecodeRelayBindAck(ack)
	if err != nil || !ok || msg != wantMessage {
		t.Fatalf("bind failed: ok=%v msg=%q (want %q) err=%v", ok, msg, wantMessage, err)
	}
	return client
}

func TestCenterRelaySignalingOnlyDropsData(t *testing.T) {
	srv := NewServer(nil, true)
	a, b := types.PublicKey{1}, types.PublicKey{2}
	sender := bindRelayTestClient(t, srv, a, protocol.RelayBindAckSignalingOnly)
	receiver := bindRelayTestClient(t, srv, b, protocol.RelayBindAckSignalingOnly)
	stamp := time.Now().UnixNano()

	// A client can bind without recognizing the mode. The server must still
	// prevent its data from reaching the destination.
	data := protocol.EncodeDataPacket(a, 1, make([]byte, 32))
	oversized := protocol.EncodeHandshakePacket(protocol.PacketHandshakeInit, a, types.PublicKey{3}, stamp, make([]byte, 4096))
	init := protocol.EncodeHandshakePacket(protocol.PacketHandshakeInit, a, types.PublicKey{3}, stamp, make([]byte, 32))
	coord, err := protocol.EncodeAuthPunchCoord(a, b, false, 0, 0, stamp, []types.Endpoint{
		{Proto: types.ProtoUDP, Addr: "127.0.0.1:12345"},
	}, func(_ []byte) ([protocol.ControlAuthTagSize]byte, error) {
		return [protocol.ControlAuthTagSize]byte{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, inner := range [][]byte{data, oversized, init, coord} {
		if err := protocol.WriteFrame(sender, protocol.EncodeRelayForward(protocol.DefaultHopTTL, a, b, inner)); err != nil {
			t.Fatalf("send relay frame: %v", err)
		}
	}
	for _, want := range [][]byte{init, coord} {
		frame, err := protocol.ReadFrame(receiver)
		if err != nil {
			t.Fatalf("read signaling frame: %v", err)
		}
		_, src, dst, got, err := protocol.DecodeRelayForward(frame)
		if err != nil || src != a || dst != b || !bytes.Equal(got, want) {
			t.Fatalf("unexpected forwarded frame: got %d bytes, want %d, err=%v", len(got), len(want), err)
		}
	}

	// A server probe also synchronizes with the reader loop after both forwards.
	if err := protocol.WriteFrame(sender, protocol.EncodeProbePacket(protocol.PacketPing, a, 1, stamp, "")); err != nil {
		t.Fatalf("send server probe: %v", err)
	}
	reply, err := protocol.ReadFrame(sender)
	if err != nil {
		t.Fatalf("read server probe reply: %v", err)
	}
	if kind, _, _, err := protocol.ParseHeader(reply); err != nil || kind != protocol.PacketPong {
		t.Fatalf("server probe returned %v, err=%v", kind, err)
	}
	if _, frames, _ := srv.Stats(); frames != 2 {
		t.Fatalf("forwarded %d frames, want only the two signaling packets", frames)
	}
}
