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

func TestStrictExitBypassPrefixesBlocksL2BroadcastMulticast(t *testing.T) {
	overlay := types.Overlay{
		IPv4Pool:       netip.MustParsePrefix("10.77.77.0/24"),
		IPv4LastSubnet: netip.MustParseAddr("10.77.253.0"),
		IPv6Pool:       netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
	}
	basePlan := RoutePlan{
		Exit:              true,
		BlockDirectBypass: true,
		Overlay:           overlay,
		ExitBypass:        []netip.Prefix{netip.MustParsePrefix("124.221.167.73/32")},
		Physical: []underlay.Route{
			{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Interface: 2, Gateway: netip.MustParseAddr("192.168.3.1")},
			{Prefix: netip.MustParsePrefix("192.168.3.0/24"), Interface: 2},
		},
	}
	contains := func(list []netip.Prefix, ip string) bool {
		addr := netip.MustParseAddr(ip)
		for _, p := range list {
			if p.Contains(addr) {
				return true
			}
		}
		return false
	}

	// AllowLAN=false must block link-local, multicast (mDNS/LLMNR/SSDP), and broadcast.
	v4, v6 := strictExitBypassPrefixes(basePlan)
	for _, blocked := range []string{"169.254.1.1", "224.0.0.251", "224.0.0.252", "239.255.255.250", "255.255.255.255", "192.168.3.1", "192.168.3.255"} {
		if contains(v4, blocked) {
			t.Fatalf("AllowLAN=false must not allow %s in %v", blocked, v4)
		}
	}
	for _, blocked := range []string{"fe80::1", "ff02::fb", "ff02::1:3"} {
		if contains(v6, blocked) {
			t.Fatalf("AllowLAN=false must not allow %s in %v", blocked, v6)
		}
	}
	if !contains(v4, "124.221.167.73") {
		t.Fatalf("explicit ExitBypass must remain permitted: %v", v4)
	}

	// AllowLAN=true + BlockL2Outbound=true keeps LAN unicast but drops broadcast/multicast/link-local.
	lanNoL2 := basePlan
	lanNoL2.AllowLAN = true
	lanNoL2.BlockL2Outbound = true
	v4, v6 = strictExitBypassPrefixes(lanNoL2)
	if !contains(v4, "192.168.3.1") || !contains(v4, "192.168.3.50") {
		t.Fatalf("LAN unicast should stay allowed when AllowLAN=true: %v", v4)
	}
	for _, blocked := range []string{"169.254.1.1", "224.0.0.251", "239.255.255.250", "255.255.255.255"} {
		if contains(v4, blocked) {
			t.Fatalf("BlockL2Outbound=true must block %s even with AllowLAN=true: %v", blocked, v4)
		}
	}
	for _, blocked := range []string{"fe80::1", "ff02::fb"} {
		if contains(v6, blocked) {
			t.Fatalf("BlockL2Outbound=true must block %s even with AllowLAN=true: %v", blocked, v6)
		}
	}
}

func TestBuildNFTStrictL2ProgramTightensARPAndDropsNonIPFrames(t *testing.T) {
	ifaces := []strictL2Interface{
		{Name: "eth0", Index: 2},
		{Name: "eth1", Index: 3},
	}
	plan := RoutePlan{
		Exit:              true,
		BlockDirectBypass: true,
		BlockL2Outbound:   true,
		ExitBypass: []netip.Prefix{
			netip.MustParsePrefix("124.221.167.73/32"),
			netip.MustParsePrefix("192.168.3.10/32"),
		},
		UnderlayPeers: []netip.Addr{
			netip.MustParseAddr("192.168.3.20"),
			netip.MustParseAddr("1.1.1.1"),
		},
		Physical: []underlay.Route{
			{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Interface: 2, Gateway: netip.MustParseAddr("192.168.3.1")},
			{Prefix: netip.MustParsePrefix("192.168.3.0/24"), Interface: 2},
		},
	}
	v4, v6 := strictExitBypassPrefixes(plan)
	prog := buildNFTStrictL2Program(plan, ifaces, v4, v6)
	if containsSubstr(prog, "meta protocol != { ip, ip6 }") {
		t.Fatalf("must not allow arbitrary non-IP L2 EtherTypes:\n%s", prog)
	}
	if !containsSubstr(prog, "meta protocol 0x888e accept") {
		t.Fatalf("expected EAPOL 0x888e rule for Wi-Fi/802.1X rekey:\n%s", prog)
	}
	if !containsSubstr(prog, "egress_0 arp operation { request, reply } arp daddr ip { 192.168.3.1, 192.168.3.10, 192.168.3.20 } accept") {
		t.Fatalf("expected eth0 ARP rule restricted to gateway + on-link bypass/peer:\n%s", prog)
	}
	if containsSubstr(prog, "egress_1 arp") {
		t.Fatalf("idle interface eth1 without IPv4 gateway must not permit ARP:\n%s", prog)
	}
	if containsSubstr(prog, "meta protocol arp accept") {
		t.Fatalf("wide ARP must not be allowed when BlockL2Outbound is enabled:\n%s", prog)
	}

	// L2-only mode (BlockL2Outbound=true without BlockDirectBypass) drops broadcast/multicast and non-IP L2 while allowing unicast IP.
	l2OnlyPlan := plan
	l2OnlyPlan.BlockDirectBypass = false
	l2OnlyProg := buildNFTStrictL2Program(l2OnlyPlan, ifaces[:1], v4, v6)
	if !containsSubstr(l2OnlyProg, "ip daddr { 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255/32 } drop") ||
		!containsSubstr(l2OnlyProg, "meta protocol { ip, ip6 } accept") ||
		!containsSubstr(l2OnlyProg, "egress_0 drop\n") {
		t.Fatalf("unexpected L2-only netdev program:\n%s", l2OnlyProg)
	}
	outProg := buildNFTL2OnlyOutputProgram(7)
	if !containsSubstr(outProg, "ip daddr { 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255/32 } drop") ||
		!containsSubstr(outProg, "ip6 daddr { fe80::/10, ff00::/8 } drop") {
		t.Fatalf("unexpected L2-only inet output program:\n%s", outProg)
	}
}

func containsSubstr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
