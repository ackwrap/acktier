package transport

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestTCPPreAuthNonRenewableDeadline(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	td := NewTCPDriver(ln, nil, nil)
	td.preAuthTimeout = 120 * time.Millisecond
	td.SetBatchHandler(func(pkts [][]byte, from types.Endpoint, connID uint64) {
		// Deliberately never call MarkAuthenticated to simulate an unauthenticated peer.
	})
	defer td.Close()

	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	// Continuously send valid length-prefixed frames to prove the pre-auth deadline
	// is NOT renewed by receiving frames before authentication succeeds.
	deadline := time.Now().Add(800 * time.Millisecond)
	closed := false
	for time.Now().Before(deadline) {
		if err := protocol.WriteFrame(client, []byte("unauth-frame")); err != nil {
			closed = true
			break
		}
		_ = client.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		var b [1]byte
		if _, rerr := client.Read(b[:]); rerr != nil {
			if ne, ok := rerr.(net.Error); !ok || !ne.Timeout() {
				closed = true
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !closed {
		t.Fatal("unauthenticated inbound connection stayed open past non-renewable pre-auth deadline")
	}
}

func TestTCPPreAuthInboundQuotaDoesNotStarveOutboundDials(t *testing.T) {
	// Target peer listener that outbound dials should still be able to reach.
	peerLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer peerLn.Close()
	go func() {
		for {
			c, err := peerLn.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()

	td := NewTCPDriver(nil, nil, nil)
	td.preAuthLimit = 2
	td.preAuthTimeout = 2 * time.Second
	defer td.Close()

	// Exhaust the pre-auth inbound quota completely.
	var pipes []net.Conn
	defer func() {
		for _, c := range pipes {
			_ = c.Close()
		}
	}()
	for i := 0; i < 2; i++ {
		c1, c2 := net.Pipe()
		pipes = append(pipes, c1, c2)
		if !td.acceptConn(fmt.Sprintf("198.51.100.%d:1234", i+1), c1) {
			t.Fatalf("expected pre-auth inbound slot %d to be accepted", i)
		}
	}

	// Third unauthenticated inbound must be rejected due to pre-auth cap.
	c3a, c3b := net.Pipe()
	defer c3a.Close()
	defer c3b.Close()
	if td.acceptConn("198.51.100.3:1234", c3a) {
		t.Fatal("expected third unauthenticated inbound connection to be rejected by pre-auth quota")
	}

	// Outbound dial MUST still succeed despite exhausted pre-auth inbound quota.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := td.Send(ctx, peerLn.Addr().String(), []byte("hello-outbound")); err != nil {
		t.Fatalf("outbound dial was starved by pre-auth inbound quota: %v", err)
	}

	// Promoting an inbound connection via MarkAuthenticated frees its pre-auth slot.
	td.mu.RLock()
	connID := td.conns["198.51.100.1:1234"].id
	td.mu.RUnlock()
	td.MarkAuthenticated("198.51.100.1:1234", connID)

	if !td.acceptConn("198.51.100.4:1234", c3a) {
		t.Fatal("expected pre-auth inbound slot to become available after MarkAuthenticated")
	}
}
