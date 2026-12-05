//go:build linux

package tun

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/linuxnet"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/pkg/types"
	"golang.org/x/sys/unix"
)

func TestLinuxRouteRecoveryFiltersIPv6ByTable(t *testing.T) {
	const table = "52390"
	v4 := netip.MustParsePrefix("10.77.77.53/32")
	v6 := netip.MustParsePrefix("fd1a:3246:14ee:77::53/128")
	d := linuxTUN{routes: routeSet{v4: {dev: "acktier0"}}}
	query := func(want []string, output string) func(string, string, ...string) (string, error) {
		return func(input, program string, args ...string) (string, error) {
			t.Helper()
			if input != "" || program != "ip" || !slices.Equal(args, want) {
				t.Fatalf("unexpected route dump: %q %s %v; want ip %v", input, program, args, want)
			}
			return output, nil
		}
	}
	families := []string{"-4", "-6"}
	onlyV4 := query([]string{"-j", "-4", "route", "show", "table", table, "proto", linuxRouteProtocol}, "[]")
	if err := d.discardMissingRoutes(table, families, onlyV4); err != nil || len(d.routes) != 0 {
		t.Fatalf("IPv4 route recovery: %v, %v", d.routes, err)
	}
	for _, tc := range []struct {
		name, output, wantDevice string
	}{
		{name: "missing table", output: `[]`},
		{name: "foreign table", output: `[{"dst":"fd1a:3246:14ee:77::53","dev":"tun0","table":"2022"}]`},
		{name: "owned table", output: `[{"dst":"fd1a:3246:14ee:77::53","dev":"acktier1","table":"52390"}]`, wantDevice: "acktier1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d.routes[v6] = routeTarget{dev: "acktier0"}
			allV6 := query([]string{"-j", "-N", "-6", "route", "show", "table", "all", "proto", linuxRouteProtocol}, tc.output)
			err := d.discardMissingRoutes(table, families, allV6)
			got, exists := d.routes[v6]
			if err != nil || exists != (tc.wantDevice != "") || got.dev != tc.wantDevice {
				t.Fatalf("IPv6 route recovery: %v, found %t, error %v", got, exists, err)
			}
		})
	}
}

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
	run("route", "add", "default", "via", "192.0.2.1", "dev", "test-uplink")
	run("route", "add", "192.168.100.0/24", "via", "192.0.2.254", "dev", "test-uplink")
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
	path("192.0.2.254", "test-uplink")
	path("192.0.3.1", dev.Name())
	path("192.168.100.113", dev.Name())
	plan.Overlay = types.Overlay{
		IPv4Pool: netip.MustParsePrefix("10.77.77.0/24"),
		IPv6Pool: netip.MustParsePrefix("fd7a:115c:a1e0::/64"),
	}
	plan.Prefixes = append(plan.Prefixes,
		netip.MustParsePrefix("10.77.77.1/32"),
		netip.MustParsePrefix("10.77.77.2/32"),
		netip.MustParsePrefix("10.80.0.0/16"),
	)
	plan.ExitBypass = []netip.Prefix{
		netip.MustParsePrefix("192.168.100.0/24"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("203.0.113.77/32"),
	}
	if err := sys.SyncNetwork(plan); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"192.168.100.1", "192.168.100.113", "192.168.100.254"} {
		out, err := exec.Command("ip", "-4", "route", "get", ip).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "via 192.0.2.254 dev test-uplink") {
			t.Fatalf("routed LAN destination %s did not use its physical gateway: %s (%v)", ip, out, err)
		}
	}
	path("192.168.99.254", dev.Name())
	path("192.168.101.1", dev.Name())
	path("10.77.77.1", dev.Name())
	path("10.77.77.2", dev.Name())
	path("10.80.1.1", dev.Name())
	path("203.0.113.1", dev.Name())
	path("203.0.113.77", "test-uplink")
	plan.ExitBypass = nil
	plan.AllowLAN = false
	if err := sys.SyncNetwork(plan); err != nil {
		t.Fatal(err)
	}
	path("192.0.2.99", dev.Name())
	path("192.168.100.113", dev.Name())
	path("203.0.113.77", dev.Name())

	ipv6Setting := "net.ipv6.conf." + dev.Name() + ".disable_ipv6"
	if err := runRouteCommand("sysctl", "-qw", ipv6Setting+"=1"); err != nil {
		t.Fatal(err)
	}
	if got := EnrollmentIPv6Support(dev); got != types.IPv6Unavailable {
		t.Fatalf("disabled tunnel reported IPv6 capability %q", got)
	}
	if err := sys.ConfigureAddresses(v4, v6); err != nil {
		t.Fatalf("configure IPv4 with IPv6 disabled: %v", err)
	}
	if err := sys.SyncNetwork(plan); err != nil {
		t.Fatalf("sync with IPv6 disabled: %v", err)
	}
	path("203.0.113.1", dev.Name())
	if out, err := exec.Command("ip", "-6", "route", "get", "2001:db8:2::1").CombinedOutput(); err == nil || !strings.Contains(string(out), "unreachable") {
		t.Fatalf("IPv6 must fail closed with IPv6 tunnel disabled: %s (%v)", out, err)
	}
	path("2001:db8:2::1", "test-uplink", "mark", "0x40000")
	if err := runRouteCommand("sysctl", "-qw", ipv6Setting+"=0"); err != nil {
		t.Fatal(err)
	}
	if got := EnrollmentIPv6Support(dev); got != types.IPv6Supported {
		t.Fatalf("enabled tunnel reported IPv6 capability %q", got)
	}
	if err := sys.ConfigureAddresses(v4, v6); err != nil {
		t.Fatal(err)
	}
	if err := sys.SyncNetwork(plan); err != nil {
		t.Fatal(err)
	}
	path("2001:db8:2::1", dev.Name())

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
