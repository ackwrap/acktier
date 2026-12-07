package kernelforward

import (
	"net/netip"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestOwnsReturnRoute(t *testing.T) {
	o := types.Overlay{
		IPv4Pool: types.DefaultPrivateIPv4Pool, IPv4LastSubnet: types.DefaultPrivateIPv4LastSubnet,
		IPv6Pool: netip.MustParsePrefix("fd01:2345::/64"),
	}
	f := &forwarder{active: true, interfaceIndex: 28, overlay: o, hasV6: true}
	owned := underlay.Route{Prefix: o.IPv6Pool, Interface: 28, Table: returnTable}
	for _, p := range append(o.IPv4Prefixes(), o.IPv6Pool) {
		r := owned
		r.Prefix = p
		if !f.OwnsReturnRoute(r) {
			t.Fatalf("did not recognize installed route %+v", r)
		}
	}
	for _, r := range []underlay.Route{
		{Prefix: owned.Prefix, Interface: 28, Table: "177"},
		{Prefix: owned.Prefix, Interface: 29, Table: returnTable},
		{Prefix: owned.Prefix, Interface: 28, Table: returnTable, Gateway: netip.MustParseAddr("fe80::1")},
		{Prefix: netip.MustParsePrefix("fd01:2345::/80"), Interface: 28, Table: returnTable},
	} {
		if f.OwnsReturnRoute(r) {
			t.Fatalf("claimed foreign route %+v", r)
		}
	}
	f.hasV6 = false
	if f.OwnsReturnRoute(owned) {
		t.Fatal("IPv4-only forwarder claimed an IPv6 route")
	}
	f.hasV6, f.active = true, false
	if f.OwnsReturnRoute(owned) {
		t.Fatal("stopped forwarder retained ownership")
	}
}
