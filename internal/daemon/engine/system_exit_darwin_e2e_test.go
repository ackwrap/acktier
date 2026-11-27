//go:build darwin

package engine_test

import (
	"context"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/dns"
	"github.com/ackwrap/acktier/internal/daemon/engine"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"golang.org/x/net/dns/dnsmessage"
)

var (
	darwinExitIPv4 = netip.MustParseAddr("203.0.113.9")
	darwinExitIPv6 = netip.MustParseAddr("2001:db8:2525::9")
)

func darwinSystemDevice(t *testing.T) tun.SystemDevice {
	t.Helper()
	if os.Getenv("ACKTIER_TEST_DARWIN_EXIT") != "1" {
		t.Skip("requires an explicitly enabled native macOS test")
	}
	if os.Geteuid() != 0 {
		t.Fatal("native macOS routing tests require root")
	}
	dev, err := tun.CreateOSDevice("", 1280)
	if err != nil {
		t.Fatal(err)
	}
	return dev.(tun.SystemDevice)
}

func TestDarwinSystemRoutes(t *testing.T) {
	dev := darwinSystemDevice(t)
	t.Cleanup(func() {
		if err := dev.Close(); err != nil {
			t.Errorf("close native utun: %v", err)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	before4, before6 := darwinPath(t, ctx, darwinExitIPv4), darwinPath(t, ctx, darwinExitIPv6)
	v4 := netip.MustParsePrefix("100.127.252.9/32")
	v6 := netip.MustParsePrefix("fd7a:115c:a1e0:2525::9/128")
	if err := dev.ConfigureAddresses(v4, v6); err != nil {
		t.Fatal(err)
	}
	if err := dev.SyncRoutes([]netip.Prefix{netip.PrefixFrom(darwinExitIPv4, 32), netip.PrefixFrom(darwinExitIPv6, 128)}); err != nil {
		t.Fatal(err)
	}
	checkDarwinPath(t, ctx, darwinExitIPv4, dev.Name())
	checkDarwinPath(t, ctx, darwinExitIPv6, dev.Name())
	if err := dev.SyncRoutes(nil); err != nil {
		t.Fatal(err)
	}
	checkDarwinPath(t, ctx, darwinExitIPv4, before4)
	checkDarwinPath(t, ctx, darwinExitIPv6, before6)
	t.Logf("native %s installed and removed dedicated IPv4 and IPv6 routes", dev.Name())
}

// Keep the pinned SSH host route outside capture. All other routes go through
// the production system TUN implementation.
type darwinExitDevice struct {
	tun.SystemDevice
	management netip.Addr
}

func (d darwinExitDevice) SyncNetwork(plan tun.RoutePlan) error {
	for _, prefix := range plan.Prefixes {
		if prefix.Contains(d.management) {
			return fmt.Errorf("test route overlaps the SSH management address: %s", prefix)
		}
	}
	plan.Physical = slices.DeleteFunc(slices.Clone(plan.Physical), func(r underlay.Route) bool {
		return r.Prefix.Bits() >= 31 && r.Prefix.Contains(d.management)
	})
	return d.SystemDevice.SyncNetwork(plan)
}

// Run over SSH only after adding an unscoped host route for the SSH peer via
// its existing gateway. The test does not change interface state or defaults.
func TestDarwinSystemExitEndToEnd(t *testing.T) {
	dev := darwinSystemDevice(t)
	ownedByEngine := false
	t.Cleanup(func() {
		if !ownedByEngine {
			_ = dev.Close()
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 65*time.Second)
	defer cancel()
	peer, err := netip.ParseAddr(os.Getenv("ACKTIER_TEST_DARWIN_SSH_PEER"))
	secondary := os.Getenv("ACKTIER_TEST_DARWIN_SECONDARY")
	if err != nil || !peer.Is4() || secondary == "" {
		t.Fatal("requires a pinned IPv4 SSH peer and a secondary uplink")
	}
	management, err := darwinRoute(ctx, "-inet", peer.String())
	if err != nil || management["interface"] == secondary ||
		!darwinPinnedSSH(ctx, peer, management["gateway"], management["interface"]) {
		t.Fatalf("cannot independently preserve SSH: %v (%v)", management, err)
	}
	checkManagement := func() {
		t.Helper()
		now, err := darwinRoute(ctx, "-inet", peer.String())
		if err != nil || now["interface"] != management["interface"] || now["gateway"] != management["gateway"] {
			t.Fatalf("SSH route changed while testing: %v (%v)", now, err)
		}
	}

	before4, before6 := darwinPath(t, ctx, darwinExitIPv4), darwinPath(t, ctx, darwinExitIPv6)
	dnsBefore := darwinServiceDNS(t, ctx)
	conflict := netip.MustParseAddr("203.0.113.249")
	if _, err := darwinCommand(ctx, "/sbin/route", "-n", "add", "-inet", "-host", conflict.String(), management["gateway"]); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := darwinCommand(context.Background(), "/sbin/route", "-n", "delete", "-inet", "-host", conflict.String(), management["gateway"]); err != nil {
			t.Errorf("remove test-only original host route: %v", err)
		}
	})
	ctrl := startSystemExitControl(t)
	cfg, err := state.LoadOrCreate("")
	if err != nil {
		t.Fatal(err)
	}
	paths := underlay.New(dev.Name())
	udp, err := paths.ListenPacket(ctx, "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udp.Close() })
	hub := transport.NewHub()
	node, err := engine.New(engine.Options{
		State: cfg, TUN: darwinExitDevice{dev, peer}, Hub: hub, Underlay: paths,
		NetMonitorInterval: 500 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	ownedByEngine = true
	t.Cleanup(func() {
		if err := node.Close(); err != nil {
			t.Errorf("close system exit client: %v", err)
		}
	})
	hub.Register(transport.NewUDPDriver(udp, node.OnTransportPacket))
	if _, err := node.Up(ctx, engine.UpRequest{ServerURL: ctrl.url, AuthKey: ctrl.key, Hostname: "client"}); err != nil {
		t.Fatal(err)
	}
	gateway, nm := ctrl.startGateway(t, ctx, darwinExitIPv4, darwinExitIPv6)
	darwinWait(t, 8*time.Second, "both exit routes approved", func() bool {
		peers := node.Status().Peers
		return len(peers) == 1 && len(peers[0].ApprovedRoutes) == 2
	})
	allowLAN := true
	if err := node.SetExitNodeOptions(nm.Self.Name, &allowLAN); err != nil {
		t.Fatal(err)
	}
	checkManagement()
	checkDarwinPath(t, ctx, darwinExitIPv4, dev.Name())
	checkDarwinPath(t, ctx, darwinExitIPv6, dev.Name())
	checkDarwinPath(t, ctx, conflict, dev.Name())
	physical, err := darwinRoute(ctx, "-inet", "-ifscope", management["interface"], conflict.String())
	if err != nil || physical["gateway"] != management["gateway"] || physical["interface"] != management["interface"] {
		t.Fatalf("conflicting host route lost its scoped physical path: %v (%v)", physical, err)
	}
	t.Log("conflicting physical IPv4 host route was captured while retaining its scoped next hop")
	checkDarwinHTTP(t, ctx, darwinExitIPv4)
	checkDarwinHTTP(t, ctx, darwinExitIPv6)
	name := fmt.Sprintf("acktier-native-%x.example.net", time.Now().UnixNano())
	out, err := darwinCommand(ctx, "/usr/bin/dscacheutil", "-q", "host", "-a", "name", name)
	if err != nil || (!strings.Contains(out, darwinExitIPv4.String()) && !strings.Contains(out, darwinExitIPv6.String())) {
		t.Fatalf("system DNS did not return an exit answer: %q (%v)", out, err)
	}
	t.Logf("%s captured IPv4 and IPv6; HTTP in both families and macOS system DNS used the exit", dev.Name())

	checkDarwinRoaming(t, ctx, paths, dev.Name(), before4, secondary)
	checkManagement()

	if err := gateway.Close(); err != nil {
		t.Fatal(err)
	}
	darwinWait(t, 20*time.Second, "exit unreachable after gateway shutdown", func() bool {
		return node.Status().ExitNodeState == "unreachable"
	})
	checkManagement()
	checkDarwinPath(t, ctx, darwinExitIPv4, dev.Name())
	checkDarwinPath(t, ctx, darwinExitIPv6, dev.Name())
	msg := dnsmessage.Message{Questions: []dnsmessage.Question{{
		Name: dnsmessage.MustNewName("offline-" + name + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
	}}}
	query, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := dns.Exchange(ctx, query, []string{dns.MagicDNSIPv4.String()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := msg.Unpack(raw); err != nil || msg.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("unreachable exit DNS did not return SERVFAIL: %s (%v)", msg.RCode, err)
	}
	t.Log("gateway shut down: status was unreachable, both routes remained captured, and DNS returned SERVFAIL")

	if err := node.SetExitNode("none"); err != nil {
		t.Fatal(err)
	}
	checkManagement()
	checkDarwinPath(t, ctx, darwinExitIPv4, before4)
	checkDarwinPath(t, ctx, darwinExitIPv6, before6)
	if !darwinPinnedSSH(ctx, conflict, management["gateway"], management["interface"]) {
		t.Fatal("original physical host route was not restored")
	}
	if after := darwinServiceDNS(t, ctx); !maps.Equal(dnsBefore, after) {
		t.Fatalf("system DNS settings were not restored: before %v, after %v", dnsBefore, after)
	}
	t.Log("exit-node none restored both original paths and network-service DNS; SSH route stayed on its original gateway")
}

func darwinPinnedSSH(ctx context.Context, peer netip.Addr, gateway, iface string) bool {
	out, err := darwinCommand(ctx, "/usr/sbin/netstat", "-rn", "-f", "inet")
	if err != nil || gateway == "" || iface == "" {
		return false
	}
	for line := range strings.Lines(out) {
		fields := strings.Fields(line)
		if len(fields) >= 4 && (fields[0] == peer.String() || fields[0] == peer.String()+"/32") &&
			fields[1] == gateway && fields[3] == iface && strings.Contains(fields[2], "H") &&
			strings.Contains(fields[2], "S") && !strings.Contains(fields[2], "I") {
			return true
		}
	}
	return false
}

func checkDarwinRoaming(t *testing.T, ctx context.Context, paths *underlay.Network, tunnel, primary, secondary string) {
	t.Helper()
	route, err := darwinRoute(ctx, "-inet", "-ifscope", secondary, "default")
	if err != nil || route["interface"] != secondary {
		t.Fatalf("secondary uplink is not usable: %v (%v)", route, err)
	}
	gateway, err := netip.ParseAddr(route["gateway"])
	if err != nil || !gateway.Is4() || primary == "" || primary == secondary {
		t.Fatalf("invalid uplink configuration: primary %q, secondary %v", primary, route)
	}
	checkDarwinSocketSource(t, ctx, paths, primary)
	const prefix = "203.0.113.0/24"
	if _, err := darwinCommand(ctx, "/sbin/route", "-n", "add", "-inet", "-net", prefix, gateway.String()); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := darwinCommand(context.Background(), "/sbin/route", "-n", "delete", "-inet", "-net", prefix, gateway.String()); err != nil {
			t.Errorf("remove test uplink route: %v", err)
		}
	}()
	iface, err := net.InterfaceByName(secondary)
	if err != nil {
		t.Fatal(err)
	}
	darwinWait(t, 8*time.Second, "engine detected the route on the secondary uplink", func() bool {
		for _, path := range paths.Snapshot().Routes {
			if path.Prefix.String() == prefix && path.Interface == iface.Index {
				return true
			}
		}
		return false
	})
	darwinWait(t, 8*time.Second, "route capture was reconciled after the uplink change", func() bool {
		current, err := darwinRoute(ctx, "-inet", darwinExitIPv4.String())
		return err == nil && current["interface"] == tunnel
	})
	checkDarwinSocketSource(t, ctx, paths, secondary)
	checkDarwinPath(t, ctx, darwinExitIPv4, tunnel)
	checkDarwinHTTP(t, ctx, darwinExitIPv4)
	t.Logf("underlay socket migrated from %s to %s for the test destination; unbound HTTP stayed on %s", primary, secondary, tunnel)
}

func checkDarwinSocketSource(t *testing.T, ctx context.Context, paths *underlay.Network, want string) {
	t.Helper()
	conn, err := paths.DialContext(ctx, "udp4", netip.AddrPortFrom(darwinExitIPv4, 49000).String())
	if err != nil {
		route, routeErr := darwinRoute(ctx, "-inet", "-ifscope", want, darwinExitIPv4.String())
		var candidates []underlay.Route
		for _, candidate := range paths.Snapshot().Routes {
			if candidate.Prefix.Contains(darwinExitIPv4) {
				candidates = append(candidates, candidate)
			}
		}
		t.Fatalf("%v; scoped route %v (%v); underlay candidates %v", err, route, routeErr, candidates)
	}
	defer conn.Close()
	local := conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
	iface, err := net.InterfaceByName(want)
	if err != nil {
		t.Fatal(err)
	}
	addrs, err := iface.Addrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range addrs {
		if prefix, err := netip.ParsePrefix(addr.String()); err == nil && prefix.Addr() == local {
			return
		}
	}
	t.Fatalf("bound underlay socket chose source %s, not %s", local, want)
}

func checkDarwinHTTP(t *testing.T, ctx context.Context, addr netip.Addr) {
	t.Helper()
	transport := &http.Transport{DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	hc := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+netip.AddrPortFrom(addr, 80).String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != "exit" {
		t.Fatalf("HTTP through utun: %q (%v)", body, err)
	}
}

func darwinServiceDNS(t *testing.T, ctx context.Context) map[string]string {
	t.Helper()
	out, err := darwinCommand(ctx, "/usr/sbin/networksetup", "-listallnetworkservices")
	if err != nil {
		t.Fatal(err)
	}
	dnsConfig := make(map[string]string)
	_, rest, _ := strings.Cut(out, "\n")
	for _, service := range strings.Split(rest, "\n") {
		if service = strings.TrimSpace(service); service != "" && !strings.HasPrefix(service, "*") {
			value, err := darwinCommand(ctx, "/usr/sbin/networksetup", "-getdnsservers", service)
			if err != nil {
				t.Fatal(err)
			}
			dnsConfig[service] = value
		}
	}
	return dnsConfig
}

func darwinCommand(ctx context.Context, path string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, args...).CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err == nil && path == "/sbin/route" && strings.Contains(text, "route: writing to routing socket:") {
		err = fmt.Errorf("routing socket operation failed")
	}
	if err != nil {
		err = fmt.Errorf("%s %v: %w: %s", path, args, err, text)
	}
	return text, err
}

func darwinRoute(ctx context.Context, args ...string) (map[string]string, error) {
	out, err := darwinCommand(ctx, "/sbin/route", append([]string{"-n", "get"}, args...)...)
	values := make(map[string]string)
	for line := range strings.Lines(out) {
		if key, value, ok := strings.Cut(line, ":"); ok {
			values[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	return values, err
}

func darwinPath(t *testing.T, ctx context.Context, addr netip.Addr) string {
	t.Helper()
	family := "-inet"
	if addr.Is6() {
		family = "-inet6"
	}
	route, err := darwinRoute(ctx, family, addr.String())
	if err != nil && !strings.Contains(err.Error(), "not in table") {
		t.Fatal(err)
	}
	return route["interface"]
}

func checkDarwinPath(t *testing.T, ctx context.Context, addr netip.Addr, want string) {
	t.Helper()
	if got := darwinPath(t, ctx, addr); got != want {
		t.Fatalf("route for %s is on %q, want %q", addr, got, want)
	}
}

func darwinWait(t *testing.T, timeout time.Duration, title string, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !ready() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out: %s", title)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
