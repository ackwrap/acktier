package quic

import (
	"context"
	"errors"
	"testing"

	"github.com/ackwrap/acktier/third_party/quic-go/internal/wire"
)

func TestDatagramBatchFIFOAndOverflow(t *testing.T) {
	q := newDatagramQueue(func() {}, nil)
	var data [2]byte
	for i := range maxDatagramRcvQueueLen + 1 {
		data = [2]byte{byte(i >> 8), byte(i)}
		q.HandleDatagramFrame(&wire.DatagramFrame{Data: data[:]})
	}
	var dst [97][]byte
	for i := 0; i < maxDatagramRcvQueueLen; {
		n, err := q.receiveBatch(t.Context(), dst[:])
		if err != nil || n != min(len(dst), maxDatagramRcvQueueLen-i) {
			t.Fatalf("n=%d err=%v", n, err)
		}
		for _, p := range dst[:n] {
			if int(p[0])*256+int(p[1]) != i {
				t.Fatalf("bad datagram at %d", i)
			}
			i++
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := q.Receive(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	q.HandleDatagramFrame(&wire.DatagramFrame{Data: []byte{42}})
	if n, err := q.receiveBatch(t.Context(), dst[:]); n != 1 || err != nil || dst[0][0] != 42 {
		t.Fatal(n, err)
	}
}
