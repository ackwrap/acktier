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
