package transport

import (
	"net/netip"
	"syscall"

	"github.com/ackwrap/acktier/pkg/types"
)

type listenerFamilies struct{ v4, v6 bool }

func (f listenerFamilies) accepts(ip netip.Addr) bool {
	return f.v4 && ip.Unmap().Is4() || f.v6 && ip.Unmap().Is6()
}

func boundFamilies(d Driver, ip netip.Addr) listenerFamilies {
	ip = ip.Unmap()
	if ip != netip.IPv6Unspecified() {
		return listenerFamilies{ip.Is4(), ip.Is6()}
	}
	var socket any
	switch d := d.(type) {
	case *UDPDriver:
		socket = d.conn
	case *TCPDriver:
		socket = d.ln
	case *AnyTLSDriver:
		socket = d.ln
	case *HY2Driver:
		if d.transport != nil {
			socket = d.transport.Conn
		}
	}
	var dual bool
	if sc, ok := socket.(syscall.Conn); ok {
		if raw, err := sc.SyscallConn(); err == nil {
			_ = raw.Control(func(fd uintptr) { dual = socketAcceptsMappedIPv4(fd) })
		}
	}
	return listenerFamilies{dual, true}
}

// ListenerFamilies returns the IP families usable by the bound transport.
func (h *Hub) ListenerFamilies(proto types.TransportProto) (v4, v6 bool) {
	if d := h.Driver(proto); d != nil {
		if ap, err := netip.ParseAddrPort(d.LocalAddr()); err == nil {
			f := boundFamilies(d, ap.Addr())
			return f.v4, f.v6
		}
	}
	return false, false
}
