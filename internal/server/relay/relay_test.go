package relay

import (
	"testing"

	"github.com/ackwrap/acktier/pkg/protocol"
)

func TestRelaySendQueueByteBudget(t *testing.T) {
	sess := &clientSession{sendCh: make(chan []byte, relaySendQueueCap), done: make(chan struct{})}
	frame := make([]byte, protocol.MaxFrameSize)
	count := relaySendQueueBytes / len(frame)
	for i := range count {
		if !sess.enqueue(frame) {
			t.Fatalf("dropped frame %d before reaching the byte budget", i)
		}
	}

	if sess.enqueue(frame) {
		t.Fatal("accepted a frame over the byte budget despite remaining slots")
	}
	if got := sess.queuedBytes.Load(); got != int64(count*len(frame)) {
		t.Fatalf("rejected frame left a reservation: %d bytes", got)
	}
}
