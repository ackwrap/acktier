package underlay

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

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
		sockErr = setUnicastInterface(windows.Handle(fd), is6, iface)
	}); err != nil {
		return err
	}
	return sockErr
}

func bindListenerSocket(raw syscall.RawConn, addr netip.Addr, snap *Snapshot, active bool) error {
	is6 := addr.Is6()
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		socket := windows.Handle(fd)
		var index, index4 int
		if active {
			index = snap.listenerIndex(is6, addr)
		}
		if is6 && addr.IsUnspecified() {
			only6, err := windows.GetsockoptInt(socket, windows.IPPROTO_IPV6, windows.IPV6_V6ONLY)
			if err != nil {
				sockErr = err
				return
			}
			if only6 == 0 {
				if active {
					index4 = snap.listenerIndex(false, netip.IPv4Unspecified())
					if index == 0 {
						// Keep IPv6 probes off Wintun when the only
						// physical path is an IPv4 uplink.
						index = index4
					}
				}
				sockErr = setUnicastInterface(socket, false, index4)
			}
		}
		if active && index == 0 && index4 == 0 {
			sockErr = fmt.Errorf("no physical interface for listener %s", addr)
			return
		}
		if sockErr == nil {
			sockErr = setUnicastInterface(socket, is6, index)
		}
	}); err != nil {
		return err
	}
	return sockErr
}

func setUnicastInterface(socket windows.Handle, is6 bool, iface int) error {
	const unicastInterface = 31 // IP_UNICAST_IF and IPV6_UNICAST_IF.
	if is6 {
		return windows.SetsockoptInt(socket, windows.IPPROTO_IPV6, unicastInterface, iface)
	}
	var index [4]byte
	binary.BigEndian.PutUint32(index[:], uint32(iface))
	return windows.SetsockoptInt(socket, windows.IPPROTO_IP, unicastInterface, int(binary.NativeEndian.Uint32(index[:])))
}

func discover(_ context.Context, tunnel string) (*Snapshot, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	physical := make(map[int]bool)
	for _, iface := range ifaces {
		physical[iface.Index] = usableInterface(iface, tunnel)
	}
	s := new(Snapshot)
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	ifRows, err := winipcfg.GetIPInterfaceTable(windows.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	type key struct {
		index uint32
		ipv6  bool
	}
	metrics := make(map[key]uint32)
	for _, row := range ifRows {
		metrics[key{row.InterfaceIndex, row.Family == windows.AF_INET6}] = row.Metric
	}
	for _, row := range rows {
		if !physical[int(row.InterfaceIndex)] || row.Loopback {
			continue
		}
		p := row.DestinationPrefix.Prefix()
		if p.IsValid() {
			metric := uint64(row.Metric) + uint64(metrics[key{row.InterfaceIndex, p.Addr().Is6()}])
			s.Routes = append(s.Routes, Route{Prefix: p.Masked(), Interface: int(row.InterfaceIndex), Gateway: row.NextHop.Addr(), Metric: metric})
		}
	}
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, 0)
	if err == nil {
		for _, adapter := range adapters {
			if !physical[int(adapter.IfIndex)] && !physical[int(adapter.IPv6IfIndex)] {
				continue
			}
			for server := adapter.FirstDNSServerAddress; server != nil; server = server.Next {
				s.DNS = appendDNS(s.DNS, server.Address.IP().String())
			}
		}
	}
	return s, nil
}

func watchRouteChanges(_ context.Context, notify func()) func() {
	cb, err := winipcfg.RegisterRouteChangeCallback(func(_ winipcfg.MibNotificationType, _ *winipcfg.MibIPforwardRow2) {
		notify()
	})
	if err != nil {
		return func() {}
	}
	return func() { _ = cb.Unregister() }
}
