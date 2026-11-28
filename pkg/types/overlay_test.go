package types

import (
	"net/netip"
	"testing"
)

func TestOverlayReservedAndPairedAddresses(t *testing.T) {
	plan := Overlay{
		IPv4Pool: DefaultPrivateIPv4Pool,
		IPv6Pool: netip.MustParsePrefix("fd4a:9d2e:7c81:77::/64"),
	}
	if err := plan.Validate(); err != nil {
		t.Fatal(err)
	}
	v4, v6 := plan.DNSAddrs()
	if v4.String() != "10.77.77.53" || v6.String() != "fd4a:9d2e:7c81:77::53" ||
		plan.IsMemberAddr(v4) || plan.IsMemberAddr(v6) {
		t.Fatalf("unreserved or unexpected resolver addresses: %v, %v", v4, v6)
	}
	for suffix, want := range map[string]string{
		"1": "fd4a:9d2e:7c81:77::1", "10": "fd4a:9d2e:7c81:77::10",
		"83": "fd4a:9d2e:7c81:77::83", "254": "fd4a:9d2e:7c81:77::254",
	} {
		got := plan.PairedIPv6(netip.MustParseAddr("10.77.77." + suffix))
		if got.String() != want || !plan.IsMemberAddr(got) {
			t.Errorf("paired .%s = %v, want %s", suffix, got, want)
		}
	}
}

func TestOverlayExtendedIPv4Range(t *testing.T) {
	plan := Overlay{
		IPv4Pool:       DefaultPrivateIPv4Pool,
		IPv6Pool:       netip.MustParsePrefix("fd4a:9d2e:7c81:77::/64"),
		IPv4LastSubnet: DefaultPrivateIPv4LastSubnet,
	}
	if err := plan.Validate(); err != nil {
		t.Fatal(err)
	}
	prefixes := plan.IPv4Prefixes()
	for subnet := range 256 {
		addr := netip.AddrFrom4([4]byte{10, 77, byte(subnet), 1})
		prefix := netip.PrefixFrom(addr, 24).Masked()
		want := subnet >= 77 && subnet <= 253
		if plan.IsMemberAddr(addr) != want || plan.OverlapsOrSpecial(prefix) != want {
			t.Errorf("unexpected membership or overlap for %s, want %v", prefix, want)
		}
		matches := 0
		for _, p := range prefixes {
			if p.Contains(addr) {
				matches++
			}
		}
		if (matches == 1) != want || matches > 1 {
			t.Errorf("%s matched %d return prefixes, want exactly one inside the pool", addr, matches)
		}
	}
	for ip, want := range map[string]string{
		"10.77.77.23":   "fd4a:9d2e:7c81:77::23",
		"10.77.78.53":   "fd4a:9d2e:7c81:77::78:53",
		"10.77.253.254": "fd4a:9d2e:7c81:77::253:254",
	} {
		if got := plan.PairedIPv6(netip.MustParseAddr(ip)); got.String() != want || !plan.IsMemberAddr(got) {
			t.Errorf("paired address for %s = %v, want %s", ip, got, want)
		}
	}
	if v4, v6 := plan.DNSAddrs(); v4.String() != "10.77.77.53" || v6.String() != "fd4a:9d2e:7c81:77::53" {
		t.Fatalf("expansion changed the DNS addresses: %v %v", v4, v6)
	}
	for _, invalid := range []string{"10.77.76.0", "10.77.77.0", "10.77.78.1", "10.77.254.0", "10.77.255.0", "10.78.78.0"} {
		plan.IPv4LastSubnet = netip.MustParseAddr(invalid)
		if err := plan.Validate(); err == nil {
			t.Errorf("accepted invalid range ending at %s", invalid)
		}
	}
}
