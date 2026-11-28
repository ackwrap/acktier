package relay

import (
	"testing"

	"github.com/ackwrap/acktier/pkg/protocol"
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
