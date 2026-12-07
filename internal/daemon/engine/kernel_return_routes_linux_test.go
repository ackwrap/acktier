package engine

import (
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/kernelforward"
	"github.com/ackwrap/acktier/internal/daemon/linuxnet"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestLinuxGatewayReturnRoutesAndForeignOverlap(t *testing.T) {
	if os.Getenv("ACKTIER_TEST_LINUX_NETNS") != "1" {
		t.Skip("requires an isolated Linux network namespace")
	}
	f, err := kernelforward.New(1280, func([]byte) {})
	if err != nil {
		t.Fatal(err)
	}
	o := types.Overlay{IPv4Pool: types.DefaultPrivateIPv4Pool, IPv6Pool: netip.MustParsePrefix("fd01:2345::/64")}
	t.Cleanup(func() {
		if err := f.Sync(nil, nil, netip.Addr{}, types.Overlay{}); err != nil {
			t.Error(err)
		}
	})
	if err := f.Sync([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, nil, netip.Addr{}, o); err != nil {
		t.Fatal(err)
	}
	e := &Engine{kernelGateway: f}
	n := underlay.New("acktier")
	refresh := func() error {
		t.Helper()
		if _, err := n.Refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
		return e.overlayConflict(o, n.Snapshot())
	}
	if err := refresh(); err != nil {
		t.Fatalf("own dual-stack gateway triggered a conflict: %v", err)
	}
	seen := map[netip.Prefix]bool{}
	for _, r := range n.Snapshot().OtherRoutes {
		if f.OwnsReturnRoute(r) {
			seen[r.Prefix] = true
		}
	}
	if !seen[o.IPv6Pool] || !seen[o.IPv4Pool] {
		t.Fatalf("did not discover both return routes: %v", seen)
	}
	ip := func(args ...string) {
		t.Helper()
		if output, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %s (%v)", args, output, err)
		}
	}
	ip("link", "add", "foreign-lan", "type", "dummy")
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", "foreign-lan").Run() })
	ip("link", "set", "foreign-lan", "up")
	// A more specific foreign route may coexist with our /64 in the same table.
	ip("-6", "route", "add", "fd01:2345::/80", "dev", "foreign-lan", "table", linuxnet.KernelReturnTable)
	if err := refresh(); !errors.Is(err, errOverlayConflict) {
		t.Fatalf("foreign overlap in return table: %v", err)
	}
	ip("-6", "route", "del", "fd01:2345::/80", "dev", "foreign-lan", "table", linuxnet.KernelReturnTable)
	if err := refresh(); err != nil {
		t.Fatalf("did not recover after foreign route withdrawal: %v", err)
	}
}
