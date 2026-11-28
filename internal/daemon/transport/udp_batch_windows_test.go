//go:build windows

package transport

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/ackwrap/acktier/pkg/types"
	"golang.org/x/sys/windows"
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
			if got := udpSegmentRun(makePackets(tc.sizes...)); got != tc.want {
				t.Fatalf("sizes %v: run=%d, want %d", tc.sizes, got, tc.want)
			}
		})
	}
}

func TestParseWindowsUDPCoalescedSize(t *testing.T) {
	if sz, ok := parseWindowsUDPCoalescedSize(nil); !ok || sz != 0 {
		t.Fatalf("empty oob: got (%d, %v), want (0, true)", sz, ok)
	}
	var ctrl udpSegmentControl
	ctrl.header.Len = unsafe.Offsetof(ctrl.size) + unsafe.Sizeof(uint32(0))
	ctrl.header.Level = windows.IPPROTO_UDP
	ctrl.header.Type = windows.UDP_COALESCED_INFO
	ctrl.size = 1316
	raw := unsafe.Slice((*byte)(unsafe.Pointer(&ctrl)), int(unsafe.Sizeof(ctrl)))
	if sz, ok := parseWindowsUDPCoalescedSize(raw); !ok || sz != 1316 {
		t.Fatalf("valid URO cmsg: got (%d, %v), want (1316, true)", sz, ok)
	}
	// Truncated cmsg length must be rejected.
	bad := append([]byte(nil), raw...)
	binary.LittleEndian.PutUint32(bad[:4], 9999)
	if _, ok := parseWindowsUDPCoalescedSize(bad); ok {
		t.Fatal("truncated cmsg was accepted")
	}
}

func TestWindowsUDPBorrowingDriverUROAndBatchReceive(t *testing.T) {
	rxSock, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 0)))
	if err != nil {
		t.Fatal(err)
	}
	txSock, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 0)))
	if err != nil {
		_ = rxSock.Close()
		t.Fatal(err)
	}

	var mu sync.Mutex
	var got [][]byte
	done := make(chan struct{}, 1)
	const total = 16
	record := func(p []byte) {
		mu.Lock()
		got = append(got, append([]byte(nil), p...))
		if len(got) == total {
			select {
			case done <- struct{}{}:
			default:
			}
		}
		mu.Unlock()
	}

	rxDrv := NewBorrowingUDPDriver(rxSock, func(pkt []byte, _ types.Endpoint) {
		record(pkt)
	}, func(pkts [][]byte, _ types.Endpoint, _ uint64) {
		for _, p := range pkts {
			record(p)
		}
	})
	defer rxDrv.Close()
	txDrv := NewUDPDriver(txSock, nil)
	defer txDrv.Close()

	want := make([][]byte, total)
	for i := range total {
		want[i] = bytes.Repeat([]byte{byte(i + 1)}, 1316)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if n, err := txDrv.SendBatch(ctx, rxDrv.LocalAddr(), want); err != nil || n != total {
		t.Fatalf("SendBatch: sent %d/%d err=%v", n, total, err)
	}
	select {
	case <-done:
	case <-ctx.Done():
		mu.Lock()
		n := len(got)
		mu.Unlock()
		t.Fatalf("received %d/%d datagrams before timeout", n, total)
	}
	mu.Lock()
	defer mu.Unlock()
	for i := range total {
		if !bytes.Equal(got[i], want[i]) {
			t.Fatalf("datagram %d mismatch: got %d bytes", i, len(got[i]))
		}
	}
}
