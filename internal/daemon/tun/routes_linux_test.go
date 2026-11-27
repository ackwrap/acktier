//go:build linux

package tun

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/linuxnet"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"golang.org/x/sys/unix"
)

// Run with ACKTIER_TEST_LINUX_NETNS=1 inside an isolated Linux network
// namespace with CAP_NET_ADMIN and /dev/net/tun.
func TestLinuxSystemExitRoutes(t *testing.T) {
	if os.Getenv("ACKTIER_TEST_LINUX_NETNS") != "1" {
		t.Skip("requires an isolated Linux network namespace")
	}
	run := func(args ...string) {
		t.Helper()
		if err := runRouteCommand("ip", args...); err != nil {
			t.Fatal(err)
		}
	}
	run("link", "add", "test-uplink", "type", "dummy")
	t.Cleanup(func() { _ = runRouteCommand("ip", "link", "delete", "test-uplink") })
	run("link", "set", "test-uplink", "up")
	run("addr", "add", "192.0.2.2/24", "dev", "test-uplink")
	run("-6", "addr", "add", "2001:db8:1::2/64", "dev", "test-uplink", "nodad")
	run("route", "add", "default", "dev", "test-uplink")
	run("-6", "route", "add", "default", "dev", "test-uplink")
	// Simulate the state that survives a dead daemon: policy rules, a LAN
	// exception on a physical interface, and a DNS firewall guard.
	run("-4", "rule", "add", "pref", linuxRulePriority, "not", "fwmark", "0x40000/0x40000", "lookup", "52390", "protocol", linuxRouteProtocol)
	run("-4", "rule", "add", "pref", linuxMarkedPriority, "fwmark", "0x40000/0x40000", "lookup", "main", "protocol", linuxRouteProtocol)
	run("-4", "route", "add", "203.0.113.0/24", "dev", "test-uplink", "table", "52390", "proto", linuxRouteProtocol)
	if _, err := linuxnet.Command(`table inet acktier_exit_dns {
 chain output { type filter hook output priority filter; policy accept; meta mark & 0x40000 != 0 return; }
}
`, "nft", "-f", "-"); err != nil {
		t.Fatal(err)
	}

	dev, err := CreateOSDevice("test-acktier", DefaultMTU)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dev.Close() })
	sys := dev.(SystemDevice)
	v4 := netip.MustParsePrefix("100.64.0.9/10")
	v6 := netip.MustParsePrefix("fd7a:115c:a1e0::9/48")
	if err := sys.ConfigureAddresses(v4, v6); err != nil {
		t.Fatal(err)
	}
	netw := underlay.New(dev.Name())
	ctx := context.Background()
	if _, err := netw.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	socket, err := netw.ListenPacket(ctx, "udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	if err := netw.Activate(); err != nil {
		t.Fatal(err)
	}
	raw, err := socket.(syscall.Conn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var mark int
	if err := raw.Control(func(fd uintptr) { mark, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK) }); err != nil {
		t.Fatal(err)
	}
	if mark != underlay.SocketMark {
		t.Fatalf("listener mark = %#x, want %#x", mark, underlay.SocketMark)
	}
	plan := RoutePlan{Prefixes: []netip.Prefix{v4.Masked(), v6.Masked()}, Exit: true, Physical: netw.Snapshot().Routes}
	if err := sys.SyncNetwork(plan); err != nil {
		t.Fatal(err)
	}
	path := func(target, expected string, extra ...string) {
		t.Helper()
		args := append([]string{"route", "get", target}, extra...)
		out, err := exec.Command("ip", args...).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "dev "+expected) {
			t.Fatalf("path to %s: got %s (%v), want %s", target, out, err, expected)
		}
	}
	path("203.0.113.1", dev.Name())
	path("2001:db8:2::1", dev.Name())
	path("203.0.113.1", "test-uplink", "mark", "0x40000")
	path("2001:db8:2::1", "test-uplink", "mark", "0x40000")
	path("192.0.2.99", dev.Name())
	run("-4", "addr", "del", v4.String(), "dev", dev.Name())
	if err := sys.ConfigureAddresses(netip.MustParsePrefix("100.64.0.10/10"), v6); err != nil {
		t.Fatalf("change an externally removed TUN address: %v", err)
	}
	plan.AllowLAN = true
	if err := sys.SyncNetwork(plan); err != nil {
		t.Fatal(err)
	}
	path("192.0.2.99", "test-uplink")
	plan.AllowLAN = false
	if err := sys.SyncNetwork(plan); err != nil {
		t.Fatal(err)
	}
	path("192.0.2.99", dev.Name())

	if err := sys.SyncRoutes(nil); err != nil {
		t.Fatal(err)
	}
	path("203.0.113.1", "test-uplink")
	path("2001:db8:2::1", "test-uplink")
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) < 2 {
		t.Fatalf("unexpected isolated interfaces: %v, %v", interfaces, err)
	}
}
