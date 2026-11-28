//go:build windows

package quic

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync/atomic"
	"syscall"
	"unsafe"

	"github.com/ackwrap/acktier/third_party/quic-go/internal/protocol"
	"golang.org/x/sys/windows"
)

func newConn(c OOBCapablePacketConn, supportsDF bool) (rawConn, error) {
	base := basicConn{PacketConn: c, supportsDF: supportsDF}
	if addr, ok := c.LocalAddr().(*net.UDPAddr); !ok || addr == nil || !supportsWindowsGSO(c) {
		return &base, nil
	}
	return &windowsGSOConn{basicConn: base, udp: c}, nil
}

func supportsWindowsGSO(c OOBCapablePacketConn) bool {
	if disabled, _ := strconv.ParseBool(os.Getenv("QUIC_GO_DISABLE_GSO")); disabled {
		return false
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	var optErr error
	err = raw.Control(func(fd uintptr) {
		_, optErr = windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_UDP, windows.UDP_SEND_MSG_SIZE)
	})
	return err == nil && optErr == nil
}

type windowsGSOConn struct {
	basicConn
	udp      OOBCapablePacketConn
	disabled atomic.Bool
}

func (c *windowsGSOConn) capabilities() connCapabilities {
	return connCapabilities{DF: c.supportsDF, GSO: !c.disabled.Load()}
}

type udpSegmentControl struct {
	header windows.WSACMSGHDR
	size   uint32
}

func (c *windowsGSOConn) WritePacket(b []byte, addr net.Addr, _ []byte, gsoSize uint16, ecn protocol.ECN) (int, error) {
	size := int(gsoSize)
	if size == 0 || len(b) <= size {
		return c.basicConn.WritePacket(b, addr, nil, 0, ecn)
	}

	if dst, ok := addr.(*net.UDPAddr); ok && dst != nil && !c.disabled.Load() {
		control := udpSegmentControl{
			header: windows.WSACMSGHDR{
				Len:   unsafe.Offsetof(udpSegmentControl{}.size) + unsafe.Sizeof(uint32(0)),
				Level: windows.IPPROTO_UDP,
				Type:  windows.UDP_SEND_MSG_SIZE,
			},
			size: uint32(size),
		}
		oob := unsafe.Slice((*byte)(unsafe.Pointer(&control)), int(unsafe.Sizeof(control)))
		_, _, err := c.udp.WriteMsgUDP(b, oob, dst)
		switch {
		case err == nil:
			// Go's Windows WSASendMsg wrapper can report zero bytes on
			// a successful synchronous message send.
			return len(b), nil
		case errors.Is(err, windows.WSAEINVAL), errors.Is(err, windows.WSAENOPROTOOPT),
			errors.Is(err, windows.WSAEOPNOTSUPP), errors.Is(err, windows.ERROR_NOT_SUPPORTED):
			c.disabled.Store(true)
		case errors.Is(err, windows.WSAEMSGSIZE):
			// Retry this batch. Let QUIC handle any individual datagram
			// that still exceeds the path MTU.
		default:
			return 0, err
		}
	}

	// These boundaries were chosen by QUIC, including any short tail.
	// A batch may already be queued when another writer disables GSO.
	for sent := 0; sent < len(b); {
		end := min(sent+size, len(b))
		n, err := c.basicConn.WritePacket(b[sent:end], addr, nil, 0, ecn)
		sent += n
		if err != nil {
			return sent, err
		}
		if sent != end {
			return sent, io.ErrShortWrite
		}
	}
	return len(b), nil
}

func inspectReadBuffer(c syscall.RawConn) (int, error) {
	var size int
	var serr error
	if err := c.Control(func(fd uintptr) {
		size, serr = windows.GetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_RCVBUF)
	}); err != nil {
		return 0, err
	}
	return size, serr
}

func inspectWriteBuffer(c syscall.RawConn) (int, error) {
	var size int
	var serr error
	if err := c.Control(func(fd uintptr) {
		size, serr = windows.GetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_SNDBUF)
	}); err != nil {
		return 0, err
	}
	return size, serr
}

type packetInfo struct {
	addr netip.Addr
}

func (i *packetInfo) OOB() []byte { return nil }
