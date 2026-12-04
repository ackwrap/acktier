package tun

import (
	"net/netip"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestExitBypassKeepsOverlayRoutesCaptured(t *testing.T) {
	prefix := netip.MustParsePrefix
	plan := RoutePlan{
		Exit:     true,
		AllowLAN: true,
		Overlay: types.Overlay{
			IPv4Pool:       prefix("10.77.77.0/24"),
			IPv4LastSubnet: netip.MustParseAddr("10.77.253.0"),
			IPv6Pool:       prefix("fd7a:115c:a1e0::/64"),
		},
		Prefixes: []netip.Prefix{prefix("10.77.77.1/32"), prefix("10.77.77.2/32"), prefix("10.80.0.0/16")},
		Physical: []underlay.Route{
			{Prefix: prefix("192.168.3.0/24"), Interface: 7},
			{Prefix: prefix("192.168.100.0/24"), Interface: 7, Gateway: netip.MustParseAddr("192.168.3.254")},
			{Prefix: prefix("0.0.0.0/0"), Interface: 7, Gateway: netip.MustParseAddr("192.168.3.1")},
		},
	}
	isDirect := func(plan RoutePlan, address string) bool {
		ip := netip.MustParseAddr(address)
		for _, route := range exitLANPaths(plan) {
			if route.Prefix.Contains(ip) {
				return true
			}
		}
		return false
	}
	paths := exitLANPaths(plan)
	if len(paths) != 1 || paths[0].Prefix != prefix("192.168.3.0/24") {
		t.Fatalf("default bypass = %v, want the entire connected /24 and no other ranges", paths)
	}
	if !isDirect(plan, "192.168.3.1") || !isDirect(plan, "192.168.3.254") {
		t.Fatal("both ends of the connected LAN must be reachable without an exception")
	}
	if isDirect(plan, "192.168.2.254") || isDirect(plan, "192.168.4.1") || isDirect(plan, "192.168.100.113") || isDirect(plan, "10.90.0.1") {
		t.Fatal("routed private addresses must not bypass the exit by default")
	}
	plan.ExitBypass = []netip.Prefix{prefix("192.168.100.113/32"), prefix("10.0.0.0/8")}
	for _, address := range []string{"192.168.100.113", "10.90.0.1"} {
		if !isDirect(plan, address) {
			t.Errorf("explicit bypass missing for %s", address)
		}
	}
	capture := captureRoutes(plan)
	for _, address := range []string{"192.168.100.113", "10.90.0.1"} {
		if capturedBy(capture, address) {
			t.Errorf("capture spills into bypass %s", address)
		}
	}
	for _, address := range []string{"10.77.77.1", "10.77.77.2", "10.77.210.91", "10.80.1.1", "192.168.100.114", "8.8.8.8"} {
		if isDirect(plan, address) || !capturedBy(capture, address) {
			t.Errorf("expected %s to stay captured", address)
		}
	}
	plan.AllowLAN = false
	if isDirect(plan, "192.168.3.2") || !isDirect(plan, "192.168.100.113") {
		t.Fatal("explicit bypass must work independently of automatic LAN access")
	}
	plan.Exit = false
	if isDirect(plan, "192.168.100.113") {
		t.Fatal("bypass routes must not be installed with the exit off")
	}
}

func TestExitBypassPreservesConnectedNextHop(t *testing.T) {
	prefix := netip.MustParsePrefix
	center := prefix("192.168.3.9/32")
	plan := RoutePlan{
		Exit: true, AllowLAN: true, ExitBypass: []netip.Prefix{center},
		Physical: []underlay.Route{
			{Prefix: prefix("192.168.3.0/24"), Interface: 7},
			{Prefix: prefix("0.0.0.0/0"), Interface: 7, Gateway: netip.MustParseAddr("192.168.3.1")},
		},
	}
	found := false
	for _, path := range exitLANPaths(plan) {
		if path.Prefix == center {
			if found || !path.Connected() {
				t.Fatalf("center exception should use only the connected route: %+v", path)
			}
			found = true
		}
	}
	if !found {
		t.Fatal("missing center exception")
	}
}

func capturedBy(routes routeSet, address string) bool {
	ip := netip.MustParseAddr(address)
	for prefix := range routes {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}
