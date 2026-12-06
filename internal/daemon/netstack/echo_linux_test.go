package netstack

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
)

func TestLinuxEchoUsesPhysicalUnderlay(t *testing.T) {
	if os.Getenv("ACKTIER_TEST_LINUX_NETNS") != "1" {
		t.Skip("requires isolated Linux network and mount namespaces")
	}
	const pingGroups = "/proc/sys/net/ipv4/ping_group_range"
	original, err := os.ReadFile(pingGroups)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.WriteFile(pingGroups, original, 0); err != nil {
			t.Error(err)
		}
	}()
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	const peer = "test-acktier-icmp"
	ip("netns", "add", peer)
	defer ip("netns", "del", peer)
	ip("link", "add", "test-uplink", "type", "veth", "peer", "name", "test-icmp")
	defer ip("link", "del", "test-uplink")
	ip("link", "set", "test-uplink", "up")
	ip("link", "set", "test-icmp", "netns", peer)
	ip("-n", peer, "link", "set", "test-icmp", "up")
	ip("addr", "add", "192.0.2.2/24", "dev", "test-uplink")
	ip("-6", "addr", "add", "2001:db8:1::2/64", "dev", "test-uplink", "nodad")
	ip("-n", peer, "addr", "add", "192.0.2.53/24", "dev", "test-icmp")
	ip("-n", peer, "-6", "addr", "add", "2001:db8:1::53/64", "dev", "test-icmp", "nodad")
	dev, err := tun.CreateOSDevice("test-acktier", 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	sys := dev.(tun.SystemDevice)
	if err := sys.ConfigureAddresses(netip.MustParsePrefix("100.64.0.9/10"), netip.MustParsePrefix("fd7a:115c:a1e0::9/48")); err != nil {
		t.Fatal(err)
	}
	paths := underlay.New(dev.Name())
	if _, err := paths.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := paths.Activate(); err != nil {
		t.Fatal(err)
	}
	if err := sys.SyncNetwork(tun.RoutePlan{Exit: true, Physical: paths.Snapshot().Routes}); err != nil {
		t.Fatal(err)
	}
	for _, groups := range []string{"0 2147483647", "1 0"} {
		if err := os.WriteFile(pingGroups, []byte(groups), 0); err != nil {
			t.Fatal(err)
		}
		for _, target := range []string{"192.0.2.53", "2001:db8:1::53"} {
			t.Run(groups+"/"+target, func(t *testing.T) {
				addr := netip.MustParseAddr(target)
				ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
				defer cancel()
				if probeEcho(ctx, addr, []byte("captured"), nil) {
					t.Fatal("ordinary Echo unexpectedly escaped the captured interface")
				}
				ctx, cancel = context.WithTimeout(context.Background(), echoTimeout)
				defer cancel()
				if !probeEcho(ctx, addr, []byte("physical"), paths) {
					t.Fatal("protected Echo did not reach the physical peer")
				}
				current, err := os.ReadFile(pingGroups)
				if err != nil || strings.Join(strings.Fields(string(current)), " ") != groups {
					t.Fatalf("ping_group_range changed: got %q, want %q (%v)", current, groups, err)
				}
			})
		}
	}
}
