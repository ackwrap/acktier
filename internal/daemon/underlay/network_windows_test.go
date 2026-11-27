package underlay

import (
	"net"
	"net/netip"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsDualStackListenerUsesIPv4UplinkForBothFamilies(t *testing.T) {
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var index int
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			index = iface.Index
			break
		}
	}
	if index == 0 {
		t.Skip("test needs a usable loopback interface index")
	}
	listener, err := net.ListenUDP("udp", &net.UDPAddr{})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	raw, err := listener.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	const unicastInterface = 31
	getOption := func(level, option int) int {
		t.Helper()
		var value int
		var socketErr error
		if err := raw.Control(func(fd uintptr) {
			value, socketErr = windows.GetsockoptInt(windows.Handle(fd), level, option)
		}); err != nil {
			t.Fatal(err)
		}
		if socketErr != nil {
			t.Fatal(socketErr)
		}
		return value
	}
	addr := listener.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
	if !addr.Is6() || getOption(windows.IPPROTO_IPV6, windows.IPV6_V6ONLY) != 0 {
		t.Skip("IPv4-mapped IPv6 sockets are unavailable")
	}
	// Use a real index on a stack with both families enabled, but give the
	// binder a snapshot with only an IPv4 physical route.
	snapshot := &Snapshot{Routes: []Route{{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Interface: index}}}
	if err := bindListenerSocket(raw, addr, snapshot, true); err != nil {
		t.Fatal(err)
	}
	// Winsock returns IP_UNICAST_IF in host order, even though setting it
	// requires a network-order interface index.
	if got := getOption(windows.IPPROTO_IP, unicastInterface); got != index {
		t.Errorf("IPv4 listener interface = %d, want %d", got, index)
	}
	if got := getOption(windows.IPPROTO_IPV6, unicastInterface); got != index {
		t.Errorf("IPv6 listener interface = %d, want physical fallback %d", got, index)
	}
	if err := bindListenerSocket(raw, addr, snapshot, false); err != nil {
		t.Fatal(err)
	}
	if v4, v6 := getOption(windows.IPPROTO_IP, unicastInterface), getOption(windows.IPPROTO_IPV6, unicastInterface); v4 != 0 || v6 != 0 {
		t.Errorf("listener bindings after disabling exit = %d, %d", v4, v6)
	}
}
