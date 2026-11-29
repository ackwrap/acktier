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
	srv := NewServer(nil)
	var keyA, keyB types.PublicKey
	keyA[0] = 1
	keyB[0] = 2

	bindClient := func(key types.PublicKey) net.Conn {
		t.Helper()
		c1, c2 := net.Pipe()
		go srv.ServeConn(c2)
		if err := protocol.WriteFrame(c1, protocol.EncodeRelayBind(key, "tok")); err != nil {
			t.Fatalf("write bind: %v", err)
		}
		ack, err := protocol.ReadFrame(c1)
		if err != nil {
			t.Fatalf("read bind ack: %v", err)
		}
		ok, msg, err := protocol.DecodeRelayBindAck(ack)
		if err != nil || !ok {
			t.Fatalf("bind failed: ok=%v msg=%q err=%v", ok, msg, err)
		}
		return c1
	}

	connA := bindClient(keyA)
	defer connA.Close()
	connB1 := bindClient(keyB)
	defer connB1.Close()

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
	connB2 := bindClient(keyB)
	defer connB2.Close()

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
