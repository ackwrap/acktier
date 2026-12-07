package underlay

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"syscall"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// DarwinScopeFlags mark the interface-scoped copies installed for underlay
// sockets. They are deliberately excluded when discovering physical paths.
const DarwinScopeFlags = unix.RTF_PROTO1 | unix.RTF_PROTO2

func bindSocket(raw syscall.RawConn, network string, dst netip.Addr, snap *Snapshot, required bool) error {
	is6 := strings.HasSuffix(network, "6")
	iface := snap.index(is6, dst)
	if iface == 0 {
		if required {
			return fmt.Errorf("no physical route for %s", network)
		}
		return nil
	}
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		sockErr = setBoundInterface(int(fd), is6, iface)
	}); err != nil {
		return err
	}
	return sockErr
}

func bindListenerSocket(raw syscall.RawConn, addr netip.Addr, snap *Snapshot, active bool) error {
	is6 := addr.Is6()
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		index := 0
		if active {
			index = snap.listenerIndex(is6, addr)
			if is6 && addr.IsUnspecified() {
				only6, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_V6ONLY)
				if err != nil {
					sockErr = err
					return
				}
				if only6 == 0 {
					// Both protocol families share the Darwin socket's
					// interface scope. Prefer the IPv4 default on a
					// dual-stack listener, including IPv4-only uplinks.
					if v4 := snap.listenerIndex(false, netip.IPv4Unspecified()); v4 != 0 {
						index = v4
					}
				}
			}
			if index == 0 {
				sockErr = fmt.Errorf("no physical interface for listener %s", addr)
				return
			}
		}
		sockErr = setBoundInterface(int(fd), is6, index)
	}); err != nil {
		return err
	}
	return sockErr
}

func setBoundInterface(fd int, is6 bool, index int) error {
	if is6 {
		return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, index)
	}
	return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_BOUND_IF, index)
}

func discover(ctx context.Context, tunnel string) (*Snapshot, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	physical := make(map[int]bool)
	for _, iface := range ifaces {
		physical[iface.Index] = usableInterface(iface, tunnel)
	}
	b, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBTypeRoute, 0)
	if err != nil {
		return nil, err
	}
	messages, err := route.ParseRIB(route.RIBTypeRoute, b)
	if err != nil {
		return nil, err
	}
	s := new(Snapshot)
	for _, m := range messages {
		r, ok := m.(*route.RouteMessage)
		if !ok || !physical[r.Index] || r.Flags&unix.RTF_UP == 0 ||
			r.Flags&(unix.RTF_LLINFO|unix.RTF_REJECT|unix.RTF_BLACKHOLE|unix.RTF_WASCLONED) != 0 ||
			r.Flags&(DarwinScopeFlags|unix.RTF_IFSCOPE) == DarwinScopeFlags|unix.RTF_IFSCOPE ||
			len(r.Addrs) <= unix.RTAX_NETMASK {
			continue
		}
		dst, mask := routeIP(r.Addrs[unix.RTAX_DST]), routeIP(r.Addrs[unix.RTAX_NETMASK])
		if !dst.IsValid() {
			continue
		}
		bits := dst.BitLen()
		if mask.IsValid() {
			bits, _ = net.IPMask(mask.AsSlice()).Size()
		} else if dst.IsUnspecified() {
			bits = 0
		}
		var gateway netip.Addr
		if r.Flags&unix.RTF_GATEWAY != 0 {
			gateway = routeIP(r.Addrs[unix.RTAX_GATEWAY])
			if !gateway.IsValid() {
				continue
			}
		}
		var metric uint64
		if r.Flags&unix.RTF_IFSCOPE != 0 {
			metric = 1
		}
		s.Routes = append(s.Routes, Route{Prefix: netip.PrefixFrom(dst, bits).Masked(), Interface: r.Index, Gateway: gateway, Metric: metric})
	}
	out, _ := exec.CommandContext(ctx, "scutil", "--dns").Output()
	for line := range strings.SplitSeq(string(out), "\n") {
		left, addr, ok := strings.Cut(line, " : ")
		if ok && strings.HasPrefix(strings.TrimSpace(left), "nameserver[") {
			s.DNS = appendDNS(s.DNS, strings.TrimSpace(addr))
		}
	}
	return s, nil
}

func routeIP(addr route.Addr) netip.Addr {
	switch a := addr.(type) {
	case *route.Inet4Addr:
		return netip.AddrFrom4(a.IP)
	case *route.Inet6Addr:
		return netip.AddrFrom16(a.IP)
	default:
		return netip.Addr{}
	}
}

func watchRouteChanges(ctx context.Context, notify func()) func() {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, 0)
	if err != nil {
		return func() {}
	}
	unix.CloseOnExec(fd)
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return func() {}
	}
	return readRouteEvents(ctx, fd, notify)
}
