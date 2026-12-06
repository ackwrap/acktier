//go:build linux

package tun

import (
	"errors"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/linuxnet"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
)

func TestLinuxStrictIPTablesNative(t *testing.T) {
	if os.Getenv("ACKTIER_TEST_LINUX_NETNS") != "1" {
		t.Skip("requires an isolated Linux network namespace")
	}
	d := &linuxTUN{name: "strict-test"}
	plan := RoutePlan{Exit: true, BlockDirectBypass: true}
	if err := d.installIPTablesDNSGuard(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.removeIPTablesDNSGuard() })
	t.Cleanup(func() { _ = d.removeIPTablesStrictGuard() })
	sync := func() {
		t.Helper()
		if err := d.installIPTablesStrictGuard(plan); err != nil {
			t.Fatal(err)
		}
	}
	sync()
	for _, bin := range []string{"iptables", "ip6tables"} {
		out, err := d.dnsOutput(bin, "-w", "-S", "OUTPUT")
		want, pos, count := strictHookPosition(out)
		if err != nil || pos != 2 || pos != want || count != 1 || !d.verifyIPTablesDNSGuard(bin) {
			t.Fatalf("%s hook order: %s (%v)", bin, out, err)
		}
	}
	d.dnsRestoreFn = func(bin, input string) error {
		t.Errorf("unexpected %s transaction for unchanged live rules:\n%s", bin, input)
		return nil
	}
	sync()
	d.dnsRestoreFn = nil

	before, err := d.dnsOutput("iptables", "-w", "-S", exitStrictIPTablesChain)
	if err != nil {
		t.Fatal(err)
	}
	plan.AllowLAN = true
	d.dnsRestoreFn = func(bin, script string) error {
		script = strings.Replace(script, "COMMIT\n", "-A "+exitStrictIPTablesChain+" -j INVALID_TARGET\nCOMMIT\n", 1)
		_, err := linuxnet.Command(script, bin, "--wait", "--noflush")
		return err
	}
	if err := d.installIPTablesStrictGuard(plan); err == nil {
		t.Fatal("expected kernel transaction to fail")
	}
	after, err := d.dnsOutput("iptables", "-w", "-S", exitStrictIPTablesChain)
	if err != nil || after != before {
		t.Fatalf("failed transaction changed live guard: %s (%v)", after, err)
	}
	d.dnsRestoreFn = nil
	if err := d.dnsCmd("iptables", "-w", "-D", exitStrictIPTablesChain, "-j", "DROP"); err != nil {
		t.Fatal(err)
	}
	sync()
	if err := d.dnsCmd("iptables", "-w", "-C", exitStrictIPTablesChain, "-j", "DROP"); err != nil {
		t.Fatalf("did not repair strict chain: %v", err)
	}
	d.dnsOutputFn = func(bin string, args ...string) (string, error) {
		if bin == "ip6tables" {
			return "", errors.New("missing ip6tables")
		}
		return linuxnet.Command("", bin, args...)
	}
	if err := d.installIPTablesStrictGuard(plan); err == nil || !strings.Contains(err.Error(), "missing ip6tables") {
		t.Fatalf("accepted incomplete IPv6 protection: %v", err)
	}
}

func TestLinuxStrictNFTNative(t *testing.T) {
	if os.Getenv("ACKTIER_TEST_LINUX_NETNS") != "1" {
		t.Skip("requires an isolated Linux network namespace")
	}
	const uplink = "strict-uplink"
	if err := runRouteCommand("ip", "link", "add", uplink, "type", "dummy"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runRouteCommand("ip", "link", "delete", uplink) })
	iface, err := net.InterfaceByName(uplink)
	if err != nil {
		t.Fatal(err)
	}
	d := &linuxTUN{name: "lo"}
	plan := RoutePlan{Exit: true, BlockDirectBypass: true, Physical: []underlay.Route{{Interface: iface.Index}}}
	t.Cleanup(func() { _ = d.removeNFTStrictTables() })
	if err := d.installNFTStrictGuard(plan); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ family, table, chain string }{
		{"inet", exitStrictFirewallTable, "output"},
		{"netdev", exitStrictFirewallTableL2, "egress_0"},
	} {
		t.Run(tc.family, func(t *testing.T) {
			if tc.family == "netdev" && !d.strictGuardL2 {
				t.Skip("kernel does not support netdev egress")
			}
			list := func() string {
				t.Helper()
				out, err := d.dnsOutput("nft", "-n", "list", "table", tc.family, tc.table)
				if err != nil {
					t.Fatal(err)
				}
				return out
			}
			before := list()
			if err := d.dnsCmd("nft", "flush", "chain", tc.family, tc.table, tc.chain); err != nil {
				t.Fatal(err)
			}
			if err := d.installNFTStrictGuard(plan); err != nil {
				t.Fatal(err)
			}
			if got := list(); got != before {
				t.Fatalf("did not restore kernel rules:\n%s", got)
			}
		})
	}
}
