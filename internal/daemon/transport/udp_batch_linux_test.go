//go:build linux

package transport_test

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestLinuxUDPBatchDatagramBoundaries(t *testing.T) {
	for _, tc := range []struct{ network, bind, peer string }{
		{"udp4", "127.0.0.1:0", "127.0.0.1"},
		{"udp6", "[::1]:0", "::1"},
		{"udp", "[::]:0", "127.0.0.1"},
	} {
		t.Run(tc.network, func(t *testing.T) {
			target, err := net.ListenPacket(tc.network, tc.bind)
			if err != nil {
				if tc.network != "udp4" {
					t.Skipf("IPv6 listener unavailable: %v", err)
				}
				t.Fatal(err)
			}
			packets := [][]byte{
				{1}, bytes.Repeat([]byte{2}, 1316), bytes.Repeat([]byte{3}, 1316),
				bytes.Repeat([]byte{4}, 91), bytes.Repeat([]byte{5}, 8192),
			}
			received := make(chan []byte, len(packets))
			receiver := transport.NewUDPDriver(target, func(pkt []byte, _ types.Endpoint) {
				received <- pkt
			})
			t.Cleanup(func() { _ = receiver.Close() })
			source, err := net.ListenPacket(tc.network, tc.bind)
			if err != nil {
				t.Fatal(err)
			}
			sender := transport.NewUDPDriver(source, nil)
			t.Cleanup(func() { _ = sender.Close() })
			_, port, err := net.SplitHostPort(receiver.LocalAddr())
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			n, err := sender.SendBatch(ctx, net.JoinHostPort(tc.peer, port), packets)
			if err != nil || n != len(packets) {
				t.Fatalf("sent %d/%d: %v", n, len(packets), err)
			}
			for _, want := range packets {
				select {
				case got := <-received:
					if !bytes.Equal(got, want) {
						t.Fatalf("datagram length=%d, want %d", len(got), len(want))
					}
				case <-ctx.Done():
					t.Fatal("timed out reading batched datagrams")
				}
			}
		})
	}
}
