//go:build windows

package transport

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestWindowsUDPBatchDatagramBoundaries(t *testing.T) {
	for _, tc := range []struct{ name, network, bind, peer string }{
		{"IPv4", "udp4", "127.0.0.1", "127.0.0.1"},
		{"IPv6", "udp6", "::1", "::1"},
		{"dual-stack IPv4", "udp", "::", "127.0.0.1"},
		{"dual-stack IPv6", "udp", "::", "::1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(tc.bind), 0))
			receiver, err := net.ListenUDP(tc.network, addr)
			if err != nil {
				if tc.network != "udp4" {
					t.Skipf("IPv6 listener unavailable: %v", err)
				}
				t.Fatal(err)
			}
			defer receiver.Close()
			TunePacketConnBuffers(receiver)
			socket, err := net.ListenUDP(tc.network, addr)
			if err != nil {
				t.Fatal(err)
			}
			sender := NewUDPDriver(socket, nil)
			defer sender.Close()

			destination := netip.AddrPortFrom(netip.MustParseAddr(tc.peer), receiver.LocalAddr().(*net.UDPAddr).AddrPort().Port())
			sourcePort := socket.LocalAddr().(*net.UDPAddr).AddrPort().Port()
			packets := make([][]byte, 0, windowsUDPBatchSize+8)
			for range windowsUDPBatchSize + 2 {
				packets = append(packets, bytes.Repeat([]byte{byte(len(packets))}, 1316))
			}
			for _, size := range []int{88, 88, 0, 2048, 2048, 1316, 256, 1316, 1316, 88} {
				packets = append(packets, bytes.Repeat([]byte{byte(len(packets))}, size))
			}
			single := []byte("ordinary datagram after batch")

			check := func(t *testing.T) {
				t.Helper()
				ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
				defer cancel()
				if n, err := sender.SendBatch(ctx, destination.String(), packets); err != nil || n != len(packets) {
					t.Fatalf("sent %d/%d datagrams: %v", n, len(packets), err)
				}
				if err := sender.Send(ctx, destination.String(), single); err != nil {
					t.Fatal(err)
				}
				deadline, _ := ctx.Deadline()
				_ = receiver.SetReadDeadline(deadline)
				buf := make([]byte, 65535)
				for i, want := range append(packets, single) {
					n, from, err := receiver.ReadFromUDPAddrPort(buf)
					if err != nil || from.Port() != sourcePort || !bytes.Equal(buf[:n], want) {
						t.Fatalf("datagram %d: got %d bytes from %v, want %d bytes from port %d: %v",
							i, n, from, len(want), sourcePort, err)
					}
				}
			}
			t.Run("automatic", check)
			if sender.batch != nil && !sender.batch.unsupported.Load() {
				sender.batch.unsupported.Store(true)
				t.Run("fallback", check)
			}
		})
	}
}

func TestWindowsUDPSegmentRunShortTail(t *testing.T) {
	makePackets := func(sizes ...int) [][]byte {
		packets := make([][]byte, len(sizes))
		for i, size := range sizes {
			packets[i] = make([]byte, size)
		}
		return packets
	}
	for _, tc := range []struct {
		name  string
		sizes []int
		want  int
	}{
		{"short tail", []int{1316, 1316, 88, 1316}, 3},
		{"short immediately after first", []int{1316, 88, 88}, 2},
		{"longer datagram", []int{88, 1316}, 1},
		{"empty datagram", []int{1316, 0, 1316}, 1},
		{"oversize first", []int{2048, 88}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := windowsUDPSegmentRun(makePackets(tc.sizes...)); got != tc.want {
				t.Fatalf("sizes %v: run=%d, want %d", tc.sizes, got, tc.want)
			}
		})
	}
}
