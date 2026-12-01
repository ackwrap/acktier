package transport

import (
	"errors"
	"net"
	"net/netip"
	"runtime"
)

var errHY2DatagramDestination = errors.New("HY2 datagram destination changed")

// Give QUIC the underlay's destination-bound UDP socket without letting it
// open another socket or send to a different peer.
func hy2PacketConn(conn net.Conn) net.PacketConn {
	if udp, ok := conn.(*net.UDPConn); ok && (runtime.GOOS == "linux" || runtime.GOOS == "windows" || runtime.GOOS == "darwin") {
		if remote, ok := udp.RemoteAddr().(*net.UDPAddr); ok {
			return connectedQUICSocket{UDPConn: udp, peer: normalizeUDPAddress(remote)}
		}
	}
	return connectedPacketConn{conn}
}

type connectedPacketConn struct{ net.Conn }

func (p connectedPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := p.Read(b)
	return n, p.RemoteAddr(), err
}

func (p connectedPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if addr == nil || addr.String() != p.RemoteAddr().String() {
		return 0, errHY2DatagramDestination
	}
	return p.Write(b)
}

func (p connectedPacketConn) SetReadBuffer(bytes int) error {
	if rb, ok := p.Conn.(interface{ SetReadBuffer(int) error }); ok {
		return rb.SetReadBuffer(bytes)
	}
	return nil
}

func (p connectedPacketConn) SetWriteBuffer(bytes int) error {
	if wb, ok := p.Conn.(interface{ SetWriteBuffer(int) error }); ok {
		return wb.SetWriteBuffer(bytes)
	}
	return nil
}

// Expose the UDP socket for QUIC's MTU probes, batched I/O, ECN and GSO.
type connectedQUICSocket struct {
	*net.UDPConn
	peer netip.AddrPort
}

func normalizeUDPAddress(addr *net.UDPAddr) netip.AddrPort {
	ap := addr.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

func (p connectedQUICSocket) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := p.Read(b)
	return n, p.RemoteAddr(), err
}

func (p connectedQUICSocket) ReadMsgUDPAddrPort(b, oob []byte) (int, int, int, netip.AddrPort, error) {
	n, oobn, flags, _, err := p.UDPConn.ReadMsgUDPAddrPort(b, oob)
	return n, oobn, flags, p.peer, err
}

func (p connectedQUICSocket) WriteTo(b []byte, addr net.Addr) (int, error) {
	if udpAddr, ok := addr.(*net.UDPAddr); !ok || udpAddr == nil || normalizeUDPAddress(udpAddr) != p.peer {
		return 0, errHY2DatagramDestination
	}
	return p.Write(b)
}

func (p connectedQUICSocket) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	if addr != nil && normalizeUDPAddress(addr) != p.peer {
		return 0, 0, errHY2DatagramDestination
	}
	return p.UDPConn.WriteMsgUDP(b, oob, nil)
}
