//go:build windows

package quic

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"github.com/ackwrap/acktier/third_party/quic-go/internal/monotime"
	"github.com/ackwrap/acktier/third_party/quic-go/internal/protocol"
	"golang.org/x/sys/windows"
)

const (
	windowsUDPRecvMaxCoalesced = 65535
	windowsUDPAddrCacheLimit   = 512
)

type windowsMsgAddrPortConn interface {
	ReadMsgUDPAddrPort(b, oob []byte) (n, oobn, flags int, addr netip.AddrPort, err error)
}

type windowsReadFromAddrPortConn interface {
	ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error)
}

func newConn(c OOBCapablePacketConn, supportsDF bool) (rawConn, error) {
	base := basicConn{PacketConn: c, supportsDF: supportsDF}
	if addr, ok := c.LocalAddr().(*net.UDPAddr); !ok || addr == nil {
		return &base, nil
	}
	gsoOK := supportsWindowsGSO(c)
	rm, _ := c.(windowsMsgAddrPortConn)
	uroOK := rm != nil && enableWindowsURO(c)
	rf, _ := c.(windowsReadFromAddrPortConn)
	if !gsoOK && !uroOK && rf == nil {
		return &base, nil
	}
	conn := &windowsGSOConn{
		basicConn:  base,
		udp:        c,
		readFromAP: rf,
	}
	if !gsoOK {
		conn.disabled.Store(true)
	}
	if uroOK {
		conn.readMsg = rm
		conn.uroEnabled = true
		conn.recvBuf = make([]byte, windowsUDPRecvMaxCoalesced)
		conn.recvOOB = make([]byte, 64)
	}
	return conn, nil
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

func enableWindowsURO(c OOBCapablePacketConn) bool {
	if disabled, _ := strconv.ParseBool(os.Getenv("QUIC_GO_DISABLE_URO")); disabled {
		return false
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	var optErr error
	err = raw.Control(func(fd uintptr) {
		optErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_UDP, windows.UDP_RECV_MAX_COALESCED_SIZE, windowsUDPRecvMaxCoalesced)
	})
	return err == nil && optErr == nil
}

type windowsGSOConn struct {
	basicConn
	udp      OOBCapablePacketConn
	disabled atomic.Bool

	// Receive-side state is owned exclusively by Transport.listen.
	readMsg    windowsMsgAddrPortConn
	readFromAP windowsReadFromAddrPortConn
	uroEnabled bool
	recvBuf    []byte
	recvOOB    []byte
	pending    []receivedPacket
	pendingIdx int
	lastAP     netip.AddrPort
	lastAddr   *net.UDPAddr
	addrCache  map[netip.AddrPort]*net.UDPAddr
}

func (c *windowsGSOConn) capabilities() connCapabilities {
	return connCapabilities{DF: c.supportsDF, GSO: !c.disabled.Load()}
}

func (c *windowsGSOConn) cachedUDPAddr(ap netip.AddrPort) *net.UDPAddr {
	if ap == c.lastAP && c.lastAddr != nil {
		return c.lastAddr
	}
	if c.addrCache == nil {
		c.addrCache = make(map[netip.AddrPort]*net.UDPAddr, 16)
	}
	if addr, ok := c.addrCache[ap]; ok {
		c.lastAP = ap
		c.lastAddr = addr
		return addr
	}
	if len(c.addrCache) >= windowsUDPAddrCacheLimit {
		clear(c.addrCache)
	}
	addr := net.UDPAddrFromAddrPort(ap)
	c.addrCache[ap] = addr
	c.lastAP = ap
	c.lastAddr = addr
	return addr
}

func (c *windowsGSOConn) ReadPacket() (receivedPacket, error) {
	if c.pendingIdx < len(c.pending) {
		p := c.pending[c.pendingIdx]
		c.pending[c.pendingIdx] = receivedPacket{}
		c.pendingIdx++
		return p, nil
	}
	if len(c.pending) > 0 {
		c.pending = c.pending[:0]
		c.pendingIdx = 0
	}

	if c.uroEnabled && c.readMsg != nil {
		for {
			n, oobn, flags, ap, err := c.readMsg.ReadMsgUDPAddrPort(c.recvBuf, c.recvOOB)
			if err != nil {
				return receivedPacket{}, err
			}
			if n == 0 || flags&(windows.MSG_TRUNC|windows.MSG_CTRUNC) != 0 {
				continue
			}
			segSize, ok := parseWindowsUDPCoalescedSize(c.recvOOB[:oobn])
			if !ok {
				continue
			}
			addr := c.cachedUDPAddr(ap)
			now := monotime.Now()
			if segSize == 0 || segSize >= n {
				m := min(n, protocol.MaxPacketBufferSize)
				buf := getPacketBuffer()
				buf.Data = buf.Data[:m]
				copy(buf.Data, c.recvBuf[:m])
				return receivedPacket{
					remoteAddr: addr,
					rcvTime:    now,
					data:       buf.Data,
					buffer:     buf,
				}, nil
			}
			for start := 0; start < n; start += segSize {
				end := min(start+segSize, n)
				segLen := min(end-start, protocol.MaxPacketBufferSize)
				buf := getPacketBuffer()
				buf.Data = buf.Data[:segLen]
				copy(buf.Data, c.recvBuf[start:start+segLen])
				c.pending = append(c.pending, receivedPacket{
					remoteAddr: addr,
					rcvTime:    now,
					data:       buf.Data,
					buffer:     buf,
				})
			}
			p := c.pending[0]
			c.pending[0] = receivedPacket{}
			c.pendingIdx = 1
			return p, nil
		}
	}

	if c.readFromAP != nil {
		buf := getPacketBuffer()
		buf.Data = buf.Data[:protocol.MaxPacketBufferSize]
		n, ap, err := c.readFromAP.ReadFromUDPAddrPort(buf.Data)
		if err != nil {
			buf.Release()
			return receivedPacket{}, err
		}
		return receivedPacket{
			remoteAddr: c.cachedUDPAddr(ap),
			rcvTime:    monotime.Now(),
			data:       buf.Data[:n],
			buffer:     buf,
		}, nil
	}

	return c.basicConn.ReadPacket()
}

func parseWindowsUDPCoalescedSize(oob []byte) (int, bool) {
	hdrSize := int(unsafe.Sizeof(windows.WSACMSGHDR{}))
	align := int(unsafe.Alignof(windows.WSACMSGHDR{}))
	for len(oob) >= hdrSize {
		hdr := (*windows.WSACMSGHDR)(unsafe.Pointer(&oob[0]))
		cmsgLen := int(hdr.Len)
		if cmsgLen < hdrSize || cmsgLen > len(oob) {
			return 0, false
		}
		if hdr.Level == windows.IPPROTO_UDP && hdr.Type == windows.UDP_COALESCED_INFO {
			data := oob[hdrSize:cmsgLen]
			if len(data) < 4 {
				return 0, false
			}
			sz := int(binary.LittleEndian.Uint32(data[:4]))
			if sz <= 0 || sz > windowsUDPRecvMaxCoalesced {
				return 0, false
			}
			return sz, true
		}
		step := (cmsgLen + align - 1) &^ (align - 1)
		if step <= 0 || step > len(oob) {
			break
		}
		oob = oob[step:]
	}
	return 0, true
}

type udpSegmentControl struct {
	header windows.WSACMSGHDR
	size   uint32
}

var udpSegmentControlPool = sync.Pool{
	New: func() any {
		return &udpSegmentControl{
			header: windows.WSACMSGHDR{
				Len:   unsafe.Offsetof(udpSegmentControl{}.size) + unsafe.Sizeof(uint32(0)),
				Level: windows.IPPROTO_UDP,
				Type:  windows.UDP_SEND_MSG_SIZE,
			},
		}
	},
}

func (c *windowsGSOConn) WritePacket(b []byte, addr net.Addr, _ []byte, gsoSize uint16, ecn protocol.ECN) (int, error) {
	size := int(gsoSize)
	if size == 0 || len(b) <= size {
		return c.basicConn.WritePacket(b, addr, nil, 0, ecn)
	}

	if dst, ok := addr.(*net.UDPAddr); ok && dst != nil && !c.disabled.Load() {
		control := udpSegmentControlPool.Get().(*udpSegmentControl)
		control.size = uint32(size)
		oob := unsafe.Slice((*byte)(unsafe.Pointer(control)), int(unsafe.Sizeof(*control)))
		_, _, err := c.udp.WriteMsgUDP(b, oob, dst)
		udpSegmentControlPool.Put(control)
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
