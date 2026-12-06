package tun

import (
	"net/netip"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestStrictExitBypassPrefixesCarvesOutOverlayAndAllowsLAN(t *testing.T) {
	overlay := types.Overlay{
		IPv4Pool:       netip.MustParsePrefix("10.77.77.0/24"),
		IPv4LastSubnet: netip.MustParseAddr("10.77.253.0"),
		IPv6Pool:       netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
	}
	plan := RoutePlan{
		Exit:              true,
		AllowLAN:          true,
		BlockDirectBypass: true,
		Overlay:           overlay,
		Prefixes: []netip.Prefix{
			netip.MustParsePrefix("10.77.77.5/32"),
			netip.MustParsePrefix("172.20.0.0/16"), // remote approved subnet must stay in tunnel
		},
		ExitBypass: []netip.Prefix{
			netip.MustParsePrefix("124.221.167.73/32"), // center IP
		},
		Physical: []underlay.Route{
			{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Interface: 2, Gateway: netip.MustParseAddr("192.168.3.1")},
			{Prefix: netip.MustParsePrefix("192.168.3.0/24"), Interface: 2},
		},
	}

	v4, v6 := strictExitBypassPrefixes(plan)
	contains := func(list []netip.Prefix, ip string) bool {
		addr := netip.MustParseAddr(ip)
		for _, p := range list {
			if p.Contains(addr) {
				return true
			}
		}
		return false
	}

	if !contains(v4, "192.168.3.1") || !contains(v4, "192.168.100.5") || !contains(v4, "172.16.3.15") {
		t.Fatalf("expected LAN/RFC1918 addresses to be permitted: %v", v4)
	}
	if !contains(v4, "124.221.167.73") {
		t.Fatalf("expected explicit ExitBypass center IP to be permitted: %v", v4)
	}
	if contains(v4, "10.77.77.5") {
		t.Fatalf("overlay IP must never bypass tunnel: %v", v4)
	}
	if contains(v4, "172.20.1.10") {
		t.Fatalf("remote approved subnet must never bypass tunnel: %v", v4)
	}
	if contains(v4, "1.1.1.1") || contains(v4, "8.8.8.8") {
		t.Fatalf("public Internet IPs must be blocked from direct bypass: %v", v4)
	}
	if !contains(v6, "fe80::1") || !contains(v6, "fd00::1") {
		t.Fatalf("expected IPv6 link-local and non-overlay ULA to be permitted: %v", v6)
	}
	if contains(v6, "fd7a:115c:a1e0::5") || contains(v6, "2606:4700:4700::1111") {
		t.Fatalf("overlay IPv6 and public IPv6 must not bypass tunnel: %v", v6)
	}
}
