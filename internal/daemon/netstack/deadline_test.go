package netstack

import (
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"gvisor.dev/gvisor/pkg/tcpip"
)

type deadlineCounter struct {
	net.Conn
	reads, writes, readTimers, writeTimers int
}

func (c *deadlineCounter) Read(p []byte) (int, error) {
	if c.reads == 100 {
		return 0, io.EOF
	}
	c.reads++
	p[0] = 1
	return 1, nil
}
func (c *deadlineCounter) Write(p []byte) (int, error)      { c.writes++; return len(p), nil }
func (c *deadlineCounter) SetReadDeadline(time.Time) error  { c.readTimers++; return nil }
func (c *deadlineCounter) SetWriteDeadline(time.Time) error { c.writeTimers++; return nil }

func TestGatewayQueueOverflowAndLeaseChange(t *testing.T) {
	deadline := time.Now().Add(time.Minute)
	lease := &deadline
	g := NewGateway(GatewayOptions{ActiveLease: func() *time.Time { return lease }})
	// Hold the consumer until the single slot fills and the lease changes.
	s := &gatewayStack{ctx: t.Context(), ingress: make(chan queuedPacket, 1)}
	g.current = s
	raw := pktutil.BuildUDPPacket(netip.MustParseAddr("100.64.0.5"), netip.MustParseAddr("203.0.113.9"), 34567, 443, []byte("data"))
	if !g.HandlePacket(raw) || !g.HandlePacket(raw) || g.BlockedPackets() != 1 {
		t.Fatal("overflow must consume the packet and count the drop")
	}
	next := deadline.Add(time.Minute)
	lease = &next
	close(s.ingress)
	g.injectLoop(s)
	if g.BlockedPackets() != 2 {
		t.Fatal("old lease reached the stack")
	}
}

func TestGatewayUDPBulkBudget(t *testing.T) {
	var used atomic.Int32
	used.Store(maxBulkUDP)
	opts := new(tcpip.SocketOptions)
	c := &gatewayUDPConn{Conn: new(deadlineCounter), used: &used, opts: opts}
	for _, want := range []bool{false, true} {
		c.received = 128<<10 - 1
		_, _ = c.Read(make([]byte, 1))
		if c.grown != want || used.Load() != maxBulkUDP || (opts.GetReceiveBufferSize() == bulkUDPBuffer) != want {
			t.Fatal(want, c.grown, used.Load(), opts.GetReceiveBufferSize())
		}
		if !want {
			used.Add(-1)
		}
	}
	c.releaseBuffer()
	if used.Load() != maxBulkUDP-1 {
		t.Fatal("UDP budget leak")
	}
}

func TestGatewayUDPReusesDeadlines(t *testing.T) {
	src, dst := new(deadlineCounter), new(deadlineCounter)
	var active atomic.Int64
	active.Store(time.Now().UnixNano())
	copyDatagrams(dst, src, 1280, &active)
	if dst.writes != 100 || src.readTimers != 1 || dst.writeTimers != 1 {
		t.Fatal(dst.writes, src.readTimers, dst.writeTimers)
	}
}
