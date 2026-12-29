//go:build linux

package engine_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/dns"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/client"
)

// This test requires separate network and mount namespaces, with a private
// /etc/resolv.conf, so the DNS and routes of the test host are never changed.
func TestLinuxSystemExitEndToEnd(t *testing.T) {
	if os.Getenv("ACKTIER_TEST_LINUX_NETNS") != "1" || os.Getenv("ACKTIER_TEST_PRIVATE_RESOLV_CONF") != "1" {
		t.Skip("requires isolated network and mount namespaces with a private resolv.conf")
	}
	testLinuxSystemExit(t, false)
}

func TestLinuxStoppedNodeRestoresSystemDNS(t *testing.T) {
	if os.Getenv("ACKTIER_TEST_LINUX_NETNS") != "1" || os.Getenv("ACKTIER_TEST_PRIVATE_RESOLV_CONF") != "1" {
		t.Skip("requires isolated network and mount namespaces with a private resolv.conf")
	}
	if os.Getenv("ACKTIER_TEST_LINUX_DNS_CRASH_CHILD") == "1" {
		dev, err := tun.CreateOSDevice("test-acktier", 1280)
		if err != nil {
			t.Fatal(err)
		}
		system := dev.(tun.SystemDevice)
		if err := system.ConfigureAddresses(netip.MustParsePrefix("100.64.0.9/10"), netip.Prefix{}); err != nil {
			t.Fatal(err)
		}
		if err := system.SyncNetwork(tun.RoutePlan{Exit: true}); err != nil {
			t.Fatal(err)
		}
		var resolver dns.SystemDNS
		if err := resolver.Enable(dev.Name()); err != nil {
			t.Fatal(err)
		}
		// Do not call Disable or Close: only the kernel closes the tunnel
		// and releases the locks when the subprocess exits.
		return
	}

	t.Run("stopped", func(t *testing.T) { checkLinuxDNSRecoveryWithoutExit(t, false) })
	t.Run("up-explicit-none", func(t *testing.T) { checkLinuxDNSRecoveryWithoutExit(t, true) })
}

func checkLinuxDNSRecoveryWithoutExit(t *testing.T, explicitNone bool) {
	t.Helper()
	before, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, exe, "-test.run=^TestLinuxStoppedNodeRestoresSystemDNS$")
	child.Env = append(child.Environ(), "ACKTIER_TEST_LINUX_DNS_CRASH_CHILD=1")
	if out, err := child.CombinedOutput(); err != nil {
		t.Fatalf("seed crashed exit configuration: %v: %s", err, out)
	}
	if raw, err := os.ReadFile("/etc/resolv.conf"); err != nil || !bytes.HasPrefix(raw, []byte("# AckTier exit DNS\n")) {
		t.Fatalf("expected a stale resolv.conf override, got %q (%v)", raw, err)
	}
	guard := func() ([]byte, error) {
		return exec.CommandContext(ctx, "nft", "list", "table", "inet", "acktier_exit_dns").CombinedOutput()
	}
	if out, err := guard(); err != nil {
		t.Fatalf("expected a stale DNS guard: %v: %s", err, out)
	}
	cfg := client.DefaultNodeConfig("")
	cfg.TUNMode, cfg.InterfaceName = client.TUNSystem, "test-acktier"
	cfg.UDPListenAddr, cfg.TCPListenAddr, cfg.HY2ListenAddr, cfg.AnyTLSListenAddr = "", "", "", ""
	if explicitNone {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfg.StatePath = filepath.Join(dir, "node.json")
		saved, err := state.LoadOrCreate(cfg.StatePath)
		if err != nil {
			t.Fatal(err)
		}
		if err := saved.Update(func(s *state.ConfigState) {
			s.WantRunning = true
			s.ExitNode = "old-gateway"
			s.ServerURL = "http://127.0.0.1:0"
		}); err != nil {
			t.Fatal(err)
		}
	}
	node, err := client.NewNode(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	if explicitNone {
		if _, err := node.Up(ctx, client.UpOptions{ExitNode: "none"}); err == nil || !strings.Contains(err.Error(), "register with") {
			t.Fatalf("expected registration to fail after restoring system DNS: %v", err)
		}
	}
	if st := node.Status(); st.ExitSystemRoutes || st.NetworkError != "" {
		t.Fatalf("node did not recover system networking with no exit: %+v", st)
	}
	if raw, err := os.ReadFile("/etc/resolv.conf"); err != nil || !bytes.Equal(raw, before) {
		t.Fatalf("stopped startup did not restore resolv.conf: %q (%v)", raw, err)
	}
	if out, err := guard(); err == nil || !strings.Contains(string(out), "No such file or directory") {
		t.Fatalf("stopped startup did not remove the stale DNS guard: %v: %s", err, out)
	}
	if out, err := exec.CommandContext(ctx, "ip", "-4", "rule", "show", "pref", "10520").CombinedOutput(); err != nil || len(out) != 0 {
		t.Fatalf("stopped startup did not remove the stale exit policy rule: %v: %s", err, out)
	}
	t.Log("startup without an exit restored DNS and cleared the orphaned guard and routing rule")
}

// Run with a private system bus and systemd-resolved, isolated network and
// mount namespaces, and a private resolv.conf.
func TestLinuxSystemExitResolvedSplitDNS(t *testing.T) {
	if os.Getenv("ACKTIER_TEST_LINUX_NETNS") != "1" || os.Getenv("ACKTIER_TEST_PRIVATE_RESOLV_CONF") != "1" ||
		os.Getenv("ACKTIER_TEST_SYSTEMD_RESOLVED") != "1" {
		t.Skip("requires isolated namespaces, a private resolv.conf, and a private systemd-resolved daemon")
	}
	testLinuxSystemExit(t, true)
}

func testLinuxSystemExit(t *testing.T, splitDNS bool) {
	t.Helper()
	query := "service.exit.lan."
	const public = "203.0.113.9"
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.CommandContext(ctx, "ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	ip("link", "set", "lo", "up")
	if splitDNS {
		ip("link", "add", "test-uplink", "type", "veth", "peer", "name", "test-dns")
	} else {
		ip("link", "add", "test-uplink", "type", "dummy")
	}
	defer ip("link", "del", "test-uplink")
	ip("link", "set", "test-uplink", "up")
	ip("addr", "add", "192.0.2.2/24", "dev", "test-uplink")
	ip("route", "add", "default", "dev", "test-uplink")
	resolvBefore, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		t.Fatal(err)
	}
	linkBefore, _ := os.Readlink("/etc/resolv.conf")
	var physicalDNS *physicalDNSFixture
	if splitDNS {
		physicalDNS = startPhysicalDNS(t, ctx, ip)
		physicalDNS.expectAnswer(t, ctx, "before.corp.example.", physicalDNSAnswer)
		t.Logf("before exit: scoped query reached the physical resolver (%d packets)", physicalDNS.count(t))
	}

	ctrl := startSystemExitControl(t)
	cfg := client.DefaultNodeConfig("")
	cfg.TUNMode, cfg.InterfaceName = client.TUNSystem, "test-acktier"
	cfg.UDPListenAddr = "127.0.0.1:0"
	cfg.TCPListenAddr, cfg.AnyTLSListenAddr, cfg.HY2ListenAddr = "", "", ""
	cfg.EnableUPnP, cfg.EnableLANDiscovery = false, false
	if splitDNS {
		cfg.NetMonitorInterval = 150 * time.Millisecond
	}
	node, err := client.NewNode(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	if _, err := node.Up(ctx, client.UpOptions{ServerURL: ctrl.url, AuthKey: ctrl.key, Hostname: "client"}); err != nil {
		t.Fatal(err)
	}

	_, nm := ctrl.startGateway(t, ctx, netip.MustParseAddr(public), netip.Addr{})
	wait := func(condition func() bool) {
		t.Helper()
		for !condition() {
			select {
			case <-ctx.Done():
				t.Fatalf("exit did not reach expected state: %+v", node.Status())
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	wait(func() bool {
		p := node.Status().Peers
		return len(p) == 1 && len(p[0].ApprovedRoutes) == 1
	})
	allowLAN := splitDNS
	if !splitDNS {
		for _, family := range []string{"-4", "-6"} {
			if family == "-6" {
				if _, err := os.Stat("/proc/net/if_inet6"); os.IsNotExist(err) {
					continue
				}
			}
			ip(family, "rule", "add", "pref", "1", "lookup", "700")
			err := node.SetExitNodeOptions(nm.Self.Name, &allowLAN)
			ip(family, "rule", "del", "pref", "1", "lookup", "700")
			if err == nil || !strings.Contains(err.Error(), "precedes AckTier exit capture") {
				t.Fatalf("%s conflicting policy accepted: %v", family, err)
			}
			if st := node.Status(); st.ExitNode != "" || st.ExitSystemRoutes || st.NetworkError != "" {
				t.Fatal("failed exit selection changed mesh state")
			}
			if got, err := os.ReadFile("/etc/resolv.conf"); err != nil || !bytes.Equal(got, resolvBefore) {
				t.Fatal("failed exit selection changed system DNS")
			}
		}
	}
	if err := node.SetExitNodeOptions(nm.Self.Name, &allowLAN); err != nil {
		t.Fatal(err)
	}
	if splitDNS {
		physicalDNS.checkCapture(t, ctx, cfg.InterfaceName, public, wait)
	} else {
		resolvDuring, _ := os.ReadFile("/etc/resolv.conf")
		if !bytes.Contains(resolvDuring, []byte(dns.MagicDNSIPv4.String())) {
			t.Fatalf("system DNS was not captured: %s", resolvDuring)
		}
	}
	answers, err := (&net.Resolver{PreferGo: true}).LookupNetIP(ctx, "ip4", query)
	if err != nil || len(answers) != 1 || answers[0].String() != public {
		t.Fatalf("DNS through system TUN: %v, %v", answers, err)
	}
	httpClient := &http.Client{Transport: &http.Transport{}, Timeout: 4 * time.Second}
	defer httpClient.CloseIdleConnections()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+public, nil)
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil || string(body) != "exit" {
		t.Fatalf("HTTP through exit: %q, %v", body, readErr)
	}

	if _, err := ctrl.admin.ApproveRoutes(ctx, nm.Self.ID, []netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	wait(func() bool { return node.Status().ExitNodeState == "unreachable" })
	if splitDNS {
		before := physicalDNS.count(t)
		if out, err := resolvedQuery(ctx, "offline.corp.example."); err == nil {
			t.Fatalf("DNS returned an answer with the exit offline: %s", out)
		}
		if got := physicalDNS.count(t); got != before {
			t.Fatalf("offline exit sent %d queries to the physical resolver", got-before)
		}
		t.Log("exit unavailable: scoped DNS failed without falling back to the physical resolver")
	}
	path := func(want string) {
		t.Helper()
		out, err := exec.CommandContext(ctx, "ip", "route", "get", public).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "dev "+want) {
			t.Fatalf("route while checking exit state: %s, %v; want dev %s", out, err, want)
		}
	}
	path(cfg.InterfaceName)
	if err := node.SetExitNode("none"); err != nil {
		t.Fatal(err)
	}
	path("test-uplink")
	if splitDNS {
		physicalDNS.expectAnswer(t, ctx, "after.corp.example.", physicalDNSAnswer)
		t.Log("exit disabled: original scoped DNS works again over the physical interface")
	}
	if linkBefore != "" {
		if linkAfter, err := os.Readlink("/etc/resolv.conf"); err != nil || linkAfter != linkBefore {
			t.Fatalf("resolv.conf symlink was not restored: %q (%v), want %q", linkAfter, err, linkBefore)
		}
	} else if resolvAfter, err := os.ReadFile("/etc/resolv.conf"); err != nil || !bytes.Equal(resolvBefore, resolvAfter) {
		t.Fatalf("system DNS was not restored: %s (%v)", resolvAfter, err)
	}
}
