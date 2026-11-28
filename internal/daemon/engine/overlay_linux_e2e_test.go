//go:build linux

package engine_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/ackwrap/acktier/internal/daemon/dns"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/server/control"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestLinuxSignedOverlayHostRoutesAndDNS(t *testing.T) {
	if os.Getenv("ACKTIER_TEST_LINUX_NETNS") != "1" || os.Getenv("ACKTIER_TEST_PRIVATE_RESOLV_CONF") != "1" {
		t.Skip("requires isolated network and mount namespaces with a private resolv.conf")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	ip := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, "ip", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("ip %v: %s (%v)", args, out, err)
		}
		return string(out)
	}

	const iface, physical = "overlay-test", "overlay-lan"
	ip("link", "set", "lo", "up")
	ip("link", "add", physical, "type", "dummy")
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", physical).Run() })
	ip("link", "set", physical, "up")
	ip("addr", "add", "192.0.2.2/24", "dev", physical)
	ip("addr", "add", "10.77.76.2/24", "dev", physical)
	ip("route", "add", "default", "dev", physical)
	ip("-6", "addr", "add", "2001:db8:1::2/64", "dev", physical, "nodad")
	ip("-6", "route", "add", "default", "dev", physical)

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust := owner.NewTrust(pub, 1)
	trust.Overlay, err = owner.NewOverlay(types.DefaultPrivateIPv4Pool, netip.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	trustFile := filepath.Join(dir, "trust.json")
	trustJSON, err := json.Marshal(trust)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(trustFile, trustJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	stateFile := filepath.Join(dir, "node.json")
	localState, err := state.LoadOrCreate(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	self4 := netip.MustParseAddr("10.77.77.1")
	self6 := trust.Overlay.PairedIPv6(self4)
	gateway4 := netip.MustParseAddr("10.77.77.2")
	gateway6 := trust.Overlay.PairedIPv6(gateway4)
	expanded := trust.Overlay
	expanded.IPv4LastSubnet = types.DefaultPrivateIPv4LastSubnet
	peer4 := netip.MustParseAddr("10.77.253.2")
	peer6 := expanded.PairedIPv6(peer4)
	snap := owner.Snapshot{
		Version: 1, ExpiresAt: time.Now().Add(time.Hour), Overlay: trust.Overlay,
		DNS: types.DNSConfig{EnableMagicDNS: true, MagicDNSSuffix: "ack.internal"},
		Members: []owner.Member{
			{ID: 1, Name: "client", NodeKey: localState.Get().NodeKey.Public(), IPv4: self4, IPv6: self6},
			{ID: 2, Name: "gateway", NodeKey: types.PublicKey{42}, IPv4: gateway4, IPv6: gateway6,
				Routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}},
		},
		PacketFilter: []types.FilterRule{owner.DenyAll()},
	}
	db, err := store.NewFileStore("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.ConfigureOwner(trust); err != nil {
		t.Fatal(err)
	}
	const adminToken = "test-admin"
	center := httptest.NewServer(control.NewServer(control.Config{AdminToken: adminToken}, db).Handler())
	t.Cleanup(center.Close)
	admin := client.NewAdminClient(center.URL, adminToken, nil)
	publish := func(snap owner.Snapshot) {
		t.Helper()
		env, err := owner.Sign(snap, priv, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if got, err := admin.PublishOwnerAuthorization(ctx, env); err != nil || got != snap.Version {
			t.Fatalf("publish v%d: got v%d (%v)", snap.Version, got, err)
		}
	}
	publish(snap)
	key, err := db.CreatePreAuthKey("overlay test", false, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cfg := client.NodeConfig{
		TUNMode: client.TUNSystem, InterfaceName: iface, StatePath: stateFile, OwnerTrustFile: trustFile,
		RequireOwner: true, EnableNetMonitor: true, NetMonitorInterval: 150 * time.Millisecond,
	}
	node, err := client.NewNode(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = node.Close() })
	if _, err := node.Up(ctx, client.UpOptions{ServerURL: center.URL, AuthKey: key.Key}); err != nil {
		t.Fatal(err)
	}
	checkRoute := func(addr, dev string) {
		t.Helper()
		if route := ip("route", "get", addr); !strings.Contains(route, " dev "+dev+" ") {
			t.Fatalf("route for %s: %s, want device %s", addr, route, dev)
		}
	}
	dns4, dns6 := trust.Overlay.DNSAddrs()
	checkRoute(gateway4.String(), iface)
	checkRoute(gateway6.String(), iface)
	checkRoute(peer4.String(), physical)
	checkRoute("10.77.77.99", physical)
	checkRoute("10.77.76.99", physical)
	checkRoute("10.77.254.99", physical)
	checkRoute("100.100.100.100", physical)
	checkDNS := func(name string, want netip.Addr) {
		t.Helper()
		q := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: 11},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET}},
		}
		query, err := q.Pack()
		if err != nil {
			t.Fatal(err)
		}
		for _, addr := range []netip.Addr{dns4, dns6} {
			checkRoute(addr.String(), iface)
			wire, err := dns.Exchange(ctx, query, []string{addr.String()}, nil)
			var reply dnsmessage.Message
			if err != nil || reply.Unpack(wire) != nil || len(reply.Answers) != 1 {
				t.Fatalf("MagicDNS at %s did not answer for %s: %v", addr, name, err)
			}
			if answer, ok := reply.Answers[0].Body.(*dnsmessage.AAAAResource); !ok || netip.AddrFrom16(answer.AAAA) != want {
				t.Fatalf("MagicDNS at %s returned unexpected data for %s: %v", addr, name, reply.Answers)
			}
		}
	}
	checkDNS("gateway.ack.internal.", gateway6)
	before, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		t.Fatal(err)
	}
	if err := node.SetExitNode("gateway"); err != nil {
		t.Fatal(err)
	}
	checkRoute("203.0.113.9", iface)
	during, err := os.ReadFile("/etc/resolv.conf")
	if err != nil || !bytes.Contains(during, []byte("nameserver "+dns4.String())) {
		t.Fatalf("expected the signed DNS address in resolv.conf: %q (%v)", during, err)
	}

	// Grow the running network without changing the gateway, client, or DNS addresses.
	snap.Version = 2
	snap.Overlay = expanded
	snap.Members = append(snap.Members, owner.Member{
		ID: 3, Name: "new-peer", NodeKey: types.PublicKey{43}, IPv4: peer4, IPv6: peer6,
	})
	publish(snap)
	waitFor := func(desc string, ready func() bool) {
		t.Helper()
		for !ready() {
			select {
			case <-ctx.Done():
				t.Fatalf("timed out waiting for %s: %+v", desc, node.Status())
			case <-time.After(30 * time.Millisecond):
			}
		}
	}
	table := strconv.Itoa(underlay.ExitRouteTable)
	hasPeerRoutes := func() bool {
		v4 := ip("-4", "route", "show", "table", table, "exact", netip.PrefixFrom(peer4, 32).String())
		v6 := ip("-6", "route", "show", "table", table, "exact", netip.PrefixFrom(peer6, 128).String())
		return strings.Contains(v4, "dev "+iface) && strings.Contains(v6, "dev "+iface)
	}
	waitFor("new signed peer host routes", hasPeerRoutes)
	status := node.Status()
	if status.IPv4 != self4.String() || status.IPv6 != self6.String() || status.ExitNode != "gateway" ||
		!status.ExitSystemRoutes || status.NetworkError != "" {
		t.Fatalf("live expansion changed node addresses or exit setup: %+v", status)
	}
	checkRoute("203.0.113.9", iface)
	checkRoute("2001:db8:2::9", iface)
	checkDNS("gateway.ack.internal.", gateway6)
	checkDNS("new-peer.ack.internal.", peer6)
	if after, err := os.ReadFile("/etc/resolv.conf"); err != nil || !bytes.Equal(after, during) {
		t.Fatalf("live expansion changed the exit resolver: %q (%v)", after, err)
	}

	// Simulate a VPN owning the same range in a separate policy table.
	ip("route", "add", "10.77.253.0/24", "dev", physical, "table", "177")
	ip("rule", "add", "pref", "10900", "lookup", "177")
	t.Cleanup(func() { _ = exec.Command("ip", "rule", "del", "pref", "10900", "lookup", "177").Run() })
	waitFor("overlay route conflict", func() bool {
		return strings.Contains(node.Status().NetworkError, "conflicts with an existing route 10.77.253.0/24")
	})
	checkRoute(dns4.String(), iface)
	if err := node.SetExitNode("none"); err != nil {
		t.Fatal(err)
	}
	if after, err := os.ReadFile("/etc/resolv.conf"); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("original resolver settings were not restored: %q (%v)", after, err)
	}
	checkRoute(peer4.String(), physical)
	ip("route", "del", "10.77.253.0/24", "dev", physical, "table", "177")
	waitFor("overlay route recovery", func() bool { return node.Status().NetworkError == "" && hasPeerRoutes() })
	checkDNS("new-peer.ack.internal.", peer6)
}
