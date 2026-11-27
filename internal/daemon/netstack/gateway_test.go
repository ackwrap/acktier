package netstack

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
)

func TestPlatformEcho(t *testing.T) {
	if os.Getenv("ACKTIER_TEST_ICMP") != "1" {
		t.Skip("requires permission for OS ICMP echo")
	}
	for _, ip := range []string{"127.0.0.1", "::1"} {
		t.Run(ip, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), echoTimeout)
			defer cancel()
			if !probeEcho(ctx, netip.MustParseAddr(ip), []byte("ack-icmp"), nil) {
				t.Fatal("did not receive a real ICMP Echo Reply")
			}
		})
	}
}

func TestGatewayTCPReassemblesAndRetransmits(t *testing.T) {
	client, target := netip.MustParseAddr("100.64.0.5"), netip.MustParseAddr("203.0.113.9")
	replies := make(chan []byte, 64)
	gateway := NewGateway(GatewayOptions{
		MTU: 1280,
		SendBack: func(raw []byte) {
			replies <- bytes.Clone(raw)
		},
		DialTCP: func(context.Context, string, string) (net.Conn, error) {
			gw, host := net.Pipe()
			go func() {
				defer host.Close()
				var request [6]byte
				if _, err := io.ReadFull(host, request[:]); err == nil {
					_, _ = host.Write(request[:])
				}
			}()
			return gw, nil
		},
	})
	defer gateway.Close()
	send := func(seq, ack uint32, flags uint8, payload string) {
		if !gateway.HandlePacket(pktutil.BuildTCPPacket(client, target, 34567, 443, seq, ack, flags, 16384, []byte(payload))) {
			t.Fatal("gateway rejected TCP packet")
		}
	}
	read := func(match func(pktutil.ParsedPacket) bool) pktutil.ParsedPacket {
		t.Helper()
		timeout := time.NewTimer(5 * time.Second)
		defer timeout.Stop()
		for {
			select {
			case raw := <-replies:
				p, err := pktutil.Parse(raw)
				if err == nil && match(p) {
					return p
				}
			case <-timeout.C:
				t.Fatal("timed out waiting for matching TCP packet")
			}
		}
	}
	send(100, 0, pktutil.TCPFlagSYN, "")
	syn := read(func(p pktutil.ParsedPacket) bool { return p.TCPFlags&pktutil.TCPFlagSYN != 0 })
	send(101, syn.SeqNum+1, pktutil.TCPFlagACK, "")
	send(104, syn.SeqNum+1, pktutil.TCPFlagACK, "def")
	send(101, syn.SeqNum+1, pktutil.TCPFlagACK, "abc")

	first := read(func(p pktutil.ParsedPacket) bool { return len(p.Payload) > 0 })
	if string(first.Payload) != "abcdef" {
		t.Fatalf("upstream saw unordered data: %q", first.Payload)
	}
	// Drop the first data segment and acknowledge only its retransmission.
	second := read(func(p pktutil.ParsedPacket) bool { return p.SeqNum == first.SeqNum && len(p.Payload) > 0 })
	if !bytes.Equal(first.Payload, second.Payload) {
		t.Fatalf("retransmitted data changed: %q", second.Payload)
	}
	send(107, second.SeqNum+uint32(len(second.Payload)), pktutil.TCPFlagACK|pktutil.TCPFlagRST, "")
}

func TestGatewayRevocationCancelsPendingDial(t *testing.T) {
	started, canceled := make(chan struct{}), make(chan error, 1)
	var allowed atomic.Bool
	allowed.Store(true)
	g := NewGateway(GatewayOptions{
		AllowFlow: func(netip.Addr, uint16, netip.Addr, uint16, uint8) bool { return allowed.Load() },
		DialTCP: func(ctx context.Context, _, _ string) (net.Conn, error) {
			close(started)
			<-ctx.Done()
			canceled <- ctx.Err()
			return nil, ctx.Err()
		},
	})
	defer g.Close()
	g.HandlePacket(pktutil.BuildTCPPacket(netip.MustParseAddr("100.64.0.5"), netip.MustParseAddr("203.0.113.9"),
		23456, 443, 1, 0, pktutil.TCPFlagSYN, 16384, nil))
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("host dial did not start")
	}
	allowed.Store(false)
	g.RevalidateFlows()
	select {
	case err := <-canceled:
		if err != context.Canceled {
			t.Fatalf("dial ended with %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("revocation did not cancel host dial")
	}
}
