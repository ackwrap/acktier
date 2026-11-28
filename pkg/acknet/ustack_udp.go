package acknet

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
)

func (s *UserspaceStack) allocEphemeralUDPPortLocked() (uint16, error) {
	for i := 0; i < 20000; i++ {
		p := uint16(40000 + (s.ephemNext.Add(1) % 20000))
		if _, busy := s.udpSockets[p]; !busy {
			return p, nil
		}
	}
	return 0, errors.New("acknet: ephemeral UDP ports exhausted")
}

type udpDgram struct {
	src  *net.UDPAddr
	data []byte
}

type ustackUDPConn struct {
	stack     *UserspaceStack
	port      uint16
	rxCh      chan udpDgram
	readDead  atomic.Int64
	closed    chan struct{}
	closeOnce sync.Once
}

func (s *UserspaceStack) ListenUDP(port uint16) (net.PacketConn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.closedCh:
		return nil, ErrStackClosed
	default:
	}
	if port == 0 {
		var err error
		port, err = s.allocEphemeralUDPPortLocked()
		if err != nil {
			return nil, err
		}
	} else if _, exists := s.udpSockets[port]; exists {
		return nil, ErrAddrInUse
	}
	uc := &ustackUDPConn{
		stack:  s,
		port:   port,
		rxCh:   make(chan udpDgram, 4096),
		closed: make(chan struct{}),
	}
	s.udpSockets[port] = uc
	return uc, nil
}

func (s *UserspaceStack) handleInboundUDP(pkt pktutil.ParsedPacket) {
	s.mu.RLock()
	uc := s.udpSockets[pkt.DstPort]
	s.mu.RUnlock()
	if uc == nil {
		return
	}
	cp := make([]byte, len(pkt.Payload))
	copy(cp, pkt.Payload)
	srcAddr := &net.UDPAddr{IP: pkt.SrcIP.AsSlice(), Port: int(pkt.SrcPort)}
	select {
	case uc.rxCh <- udpDgram{src: srcAddr, data: cp}:
	default:
	}
}

func (u *ustackUDPConn) ReadFrom(p []byte) (int, net.Addr, error) {
	var timerCh <-chan time.Time
	if dl := u.readDead.Load(); dl > 0 {
		rem := time.Until(time.Unix(0, dl))
		if rem <= 0 {
			return 0, nil, os.ErrDeadlineExceeded
		}
		t := time.NewTimer(rem)
		defer t.Stop()
		timerCh = t.C
	}
	select {
	case <-u.closed:
		return 0, nil, net.ErrClosed
	case <-u.stack.closedCh:
		return 0, nil, net.ErrClosed
	case <-timerCh:
		return 0, nil, os.ErrDeadlineExceeded
	case dg := <-u.rxCh:
		return copy(p, dg.data), dg.src, nil
	}
}

func (u *ustackUDPConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-u.closed:
		return 0, net.ErrClosed
	default:
	}
	var dstIP netip.Addr
	var dstPort uint16
	if uaddr, ok := addr.(*net.UDPAddr); ok && uaddr != nil {
		ip, ok := netip.AddrFromSlice(uaddr.IP)
		if !ok || uaddr.Port < 0 || uaddr.Port > 65535 {
			return 0, errors.New("invalid destination IP")
		}
		dstIP = ip.Unmap()
		dstPort = uint16(uaddr.Port)
	} else {
		uaddr, err := net.ResolveUDPAddr("udp", addr.String())
		if err != nil {
			return 0, err
		}
		ip, ok := netip.AddrFromSlice(uaddr.IP)
		if !ok {
			return 0, errors.New("invalid destination IP")
		}
		dstIP = ip.Unmap()
		dstPort = uint16(uaddr.Port)
	}
	srcIP, err := u.stack.localIPFor(dstIP)
	if err != nil {
		return 0, err
	}
	l3 := pktutil.BuildUDPPacket(srcIP, dstIP, u.port, dstPort, p)
	u.stack.emitL3(l3)
	return len(p), nil
}

func (u *ustackUDPConn) LocalAddr() net.Addr {
	v4, _ := u.stack.LocalIPs()
	return &net.UDPAddr{IP: v4.AsSlice(), Port: int(u.port)}
}

func (u *ustackUDPConn) Close() error {
	u.closeOnce.Do(func() {
		close(u.closed)
		u.stack.mu.Lock()
		if cur, ok := u.stack.udpSockets[u.port]; ok && cur == u {
			delete(u.stack.udpSockets, u.port)
		}
		u.stack.mu.Unlock()
	})
	return nil
}

func (u *ustackUDPConn) SetDeadline(t time.Time) error {
	return u.SetReadDeadline(t)
}

func (u *ustackUDPConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		u.readDead.Store(0)
	} else {
		u.readDead.Store(t.UnixNano())
	}
	return nil
}

func (u *ustackUDPConn) SetWriteDeadline(_ time.Time) error { return nil }

// connectedUDPConn adapts a bound ustackUDPConn + remote UDPAddr to net.Conn.
type connectedUDPConn struct {
	*ustackUDPConn
	remote *net.UDPAddr
}

func (c *connectedUDPConn) Read(b []byte) (int, error) {
	n, _, err := c.ReadFrom(b)
	return n, err
}

func (c *connectedUDPConn) Write(b []byte) (int, error) {
	return c.WriteTo(b, c.remote)
}

func (c *connectedUDPConn) RemoteAddr() net.Addr { return c.remote }
