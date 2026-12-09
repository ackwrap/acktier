package kernelforward

import (
	"io"
	"net/netip"
	"sync"
	"testing"
)

type burstTestTUN struct {
	mtu    int
	ch     chan []byte
	closed chan struct{}
	once   sync.Once
}

func newBurstTestTUN(mtu int, queued int) *burstTestTUN {
	return &burstTestTUN{
		mtu:    mtu,
		ch:     make(chan []byte, queued),
		closed: make(chan struct{}),
	}
}

func (d *burstTestTUN) Name() string                                               { return "burst-test0" }
func (d *burstTestTUN) MTU() int                                                   { return d.mtu }
func (d *burstTestTUN) Configure(netip.Prefix, netip.Prefix, []netip.Prefix) error { return nil }
func (d *burstTestTUN) WritePacket([]byte) error                                   { return nil }

func (d *burstTestTUN) ReadPacket(buf []byte) (int, error) {
	select {
	case pkt := <-d.ch:
		return copy(buf, pkt), nil
	case <-d.closed:
		return 0, io.EOF
	}
}

func (d *burstTestTUN) TryReadPacket(buf []byte) (int, error) {
	select {
	case pkt := <-d.ch:
		return copy(buf, pkt), nil
	default:
		return 0, nil
	}
}

func (d *burstTestTUN) Close() error {
	d.once.Do(func() { close(d.closed) })
	return nil
}

func TestReadReplyBurstsCoalescesReadyPackets(t *testing.T) {
	dev := newBurstTestTUN(1280, 128)
	const totalPkts = 40
	for i := range totalPkts {
		pkt := make([]byte, 64)
		pkt[0] = 0x45
		pkt[63] = byte(i)
		dev.ch <- pkt
	}

	var batches [][]int
	done := make(chan struct{})
	go func() {
		defer close(done)
		ReadReplyBursts(dev, func(pkts [][]byte) {
			tags := make([]int, len(pkts))
			for i, p := range pkts {
				tags[i] = int(p[63])
			}
			batches = append(batches, tags)
			_ = dev.Close()
		})
	}()
	<-done

	if len(batches) != 1 || len(batches[0]) != totalPkts {
		t.Fatalf("expected 1 coalesced burst of %d packets, got %d bursts (%v)", totalPkts, len(batches), batches)
	}
	for i, tag := range batches[0] {
		if tag != i {
			t.Fatalf("packet[%d] tag = %d, want %d", i, tag, i)
		}
	}
}
