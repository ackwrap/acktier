//go:build windows

package quic

import (
	"bytes"
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/ackwrap/acktier/third_party/quic-go/internal/protocol"
	"golang.org/x/sys/windows"
)

type gsoSocketTestDouble struct {
	OOBCapablePacketConn
	batchCalls int
	batchError error
	write      func([]byte, net.Addr) (int, error)
}

func (s *gsoSocketTestDouble) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	s.batchCalls++
	if s.OOBCapablePacketConn == nil {
		return 0, 0, s.batchError
	}
	n, oobn, err := s.OOBCapablePacketConn.WriteMsgUDP(b, oob, addr)
	s.batchError = err
	return n, oobn, err
}

func (s *gsoSocketTestDouble) WriteTo(b []byte, addr net.Addr) (int, error) {
	if s.write != nil {
		return s.write(b, addr)
	}
	return s.OOBCapablePacketConn.WriteTo(b, addr)
}

func TestWindowsGSODatagramBoundaries(t *testing.T) {
	t.Setenv("QUIC_GO_DISABLE_GSO", "false")
	for _, test := range []struct{ network, loopback string }{
		{"udp4", "127.0.0.1"},
		{"udp6", "::1"},
	} {
		t.Run(test.network, func(t *testing.T) {
			bind := &net.UDPAddr{IP: net.ParseIP(test.loopback)}
			receiver, err := net.ListenUDP(test.network, bind)
			if err != nil {
				if test.network == "udp6" {
					t.Skipf("IPv6 unavailable: %v", err)
				}
				t.Fatal(err)
			}
			defer receiver.Close()
			sender, err := net.ListenUDP(test.network, bind)
			if err != nil {
				t.Fatal(err)
			}
			defer sender.Close()
			if err := receiver.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}

			socket := &gsoSocketTestDouble{OOBCapablePacketConn: sender}
			conn, err := newConn(socket, true)
			if err != nil {
				t.Fatal(err)
			}
			if !conn.capabilities().GSO {
				t.Skip("Winsock UDP segmentation unavailable")
			}

			const segment = 1366
			datagrams := [][]byte{
				bytes.Repeat([]byte{1}, segment),
				bytes.Repeat([]byte{2}, segment),
				bytes.Repeat([]byte{3}, 173),
			}
			payload := bytes.Join(datagrams, nil)
			n, err := conn.WritePacket(payload, receiver.LocalAddr(), nil, segment, protocol.ECNUnsupported)
			if err != nil || n != len(payload) || socket.batchCalls != 1 {
				t.Fatalf("segmented send: %d bytes, %d batch calls, err=%v", n, socket.batchCalls, err)
			}

			buf := make([]byte, 2*segment)
			source := sender.LocalAddr().(*net.UDPAddr).AddrPort()
			for i, want := range datagrams {
				n, from, err := receiver.ReadFromUDPAddrPort(buf)
				if err != nil || from != source || !bytes.Equal(buf[:n], want) {
					t.Fatalf("datagram %d: got %d bytes from %v (%v), want %d bytes from %v",
						i, n, from, err, len(want), source)
				}
			}
			if socket.batchError != nil {
				t.Skipf("provider rejected segmentation; ordinary sends delivered the datagrams: %v", socket.batchError)
			}
		})
	}
}

func TestWindowsGSOFallback(t *testing.T) {
	for _, test := range []struct {
		name       string
		err        error
		wantGSO    bool
		batchCalls int
	}{
		{"unsupported", windows.WSAEOPNOTSUPP, false, 1},
		{"message size", windows.WSAEMSGSIZE, true, 2},
		{"closed", net.ErrClosed, true, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			socket := &gsoSocketTestDouble{batchError: test.err}
			var received []string
			socket.write = func(b []byte, _ net.Addr) (int, error) {
				received = append(received, string(b))
				return len(b), nil
			}
			conn := &windowsGSOConn{basicConn: basicConn{PacketConn: socket}, udp: socket}
			dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}

			for range 2 {
				received = nil
				n, err := conn.WritePacket([]byte("aaabbbcc"), dst, nil, 3, protocol.ECNUnsupported)
				if errors.Is(test.err, net.ErrClosed) {
					if !errors.Is(err, test.err) || n != 0 || len(received) != 0 {
						t.Fatalf("terminal error: n=%d, err=%v, ordinary writes=%v", n, err, received)
					}
					continue
				}
				if err != nil || n != 8 || !slices.Equal(received, []string{"aaa", "bbb", "cc"}) {
					t.Fatalf("fallback: n=%d, err=%v, datagrams=%v", n, err, received)
				}
			}
			if conn.capabilities().GSO != test.wantGSO || socket.batchCalls != test.batchCalls {
				t.Fatalf("GSO=%t, batch calls=%d; want %t and %d",
					conn.capabilities().GSO, socket.batchCalls, test.wantGSO, test.batchCalls)
			}
		})
	}
}

func TestWindowsGSOPreservesIndividualMTUError(t *testing.T) {
	socket := &gsoSocketTestDouble{batchError: windows.WSAEMSGSIZE}
	var writes int
	socket.write = func(b []byte, _ net.Addr) (int, error) {
		writes++
		if writes == 2 {
			return 0, windows.WSAEMSGSIZE
		}
		return len(b), nil
	}
	conn := &windowsGSOConn{basicConn: basicConn{PacketConn: socket}, udp: socket}
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
	n, err := conn.WritePacket([]byte("aaabbbcc"), dst, nil, 3, protocol.ECNUnsupported)
	if n != 3 || !errors.Is(err, windows.WSAEMSGSIZE) || writes != 2 || !conn.capabilities().GSO {
		t.Fatalf("MTU error: n=%d, err=%v, ordinary writes=%d, GSO=%t", n, err, writes, conn.capabilities().GSO)
	}
}

func TestWindowsGSOCanBeDisabled(t *testing.T) {
	t.Setenv("QUIC_GO_DISABLE_GSO", "true")
	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	conn, err := newConn(sender, true)
	if err != nil {
		t.Fatal(err)
	}
	if caps := conn.capabilities(); caps.GSO || !caps.DF {
		t.Fatalf("expected ordinary sends with DF, got %+v", caps)
	}
}
