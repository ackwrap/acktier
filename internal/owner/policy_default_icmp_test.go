package owner

import (
	"net/netip"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/filter"
	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestDefaultICMPUsesOnlySignedMemberAddresses(t *testing.T) {
	a, b := netip.MustParseAddr("10.77.77.1"), netip.MustParseAddr("10.77.77.2")
	p := Policy{
		Overlay: types.Overlay{
			IPv4Pool: netip.MustParsePrefix("10.77.77.0/24"),
			IPv6Pool: netip.MustParsePrefix("fd7a:115c:a1e0:77::/64"),
		},
		Members: []Member{
			{ID: 1, Name: "client", NodeKey: types.PublicKey{1}, IPv4: a, IPv6: netip.MustParseAddr("fd7a:115c:a1e0:77::1")},
			{ID: 2, Name: "gateway", NodeKey: types.PublicKey{2}, IPv4: b, IPv6: netip.MustParseAddr("fd7a:115c:a1e0:77::2"),
				Routes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}},
		},
		ACL: types.ACLPolicy{ACLs: []types.ACLGrantEntry{
			{Action: "drop", Proto: "icmp", Src: []string{"node:2"}, Dst: []string{"node:1"}},
		}},
	}
	snap, origins, err := p.Preview()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		src, dst netip.Addr
		proto    uint8
		want     types.FilterAction
	}{
		{a, b, pktutil.ProtoICMPv4, types.FilterAccept},
		{b, a, pktutil.ProtoICMPv4, types.FilterDrop},
		{a, netip.MustParseAddr("10.77.77.3"), pktutil.ProtoICMPv4, types.FilterDrop},
		{a, netip.MustParseAddr("192.168.1.2"), pktutil.ProtoICMPv4, types.FilterDrop},
		{p.Members[0].IPv6, p.Members[1].IPv6, pktutil.ProtoICMPv6, types.FilterAccept},
		{p.Members[1].IPv6, p.Members[0].IPv6, pktutil.ProtoICMPv6, types.FilterDrop},
		{p.Members[0].IPv6, netip.MustParseAddr("fd7a:115c:a1e0:77::3"), pktutil.ProtoICMPv6, types.FilterDrop},
		{a, b, pktutil.ProtoTCP, types.FilterDrop},
	} {
		i := filter.FirstMatch(snap.PacketFilter, pktutil.ParsedPacket{SrcIP: tc.src, DstIP: tc.dst, Proto: tc.proto})
		if i < 0 || snap.PacketFilter[i].Action != tc.want {
			t.Fatalf("%v → %v protocol %d: rule %d, want %s", tc.src, tc.dst, tc.proto, i, tc.want)
		}
		if tc.want == types.FilterAccept && i < len(origins) {
			t.Fatal("the default ICMP allowance must not have an explicit ACL rule number")
		}
	}
	legacyRules, _, err := p.compileRules(false)
	if err != nil {
		t.Fatal(err)
	}
	ipv4Rules, err := withMemberICMP(legacyRules, p.memberICMPRules()[:1])
	if err != nil {
		t.Fatal(err)
	}
	for _, rules := range [][]types.FilterRule{legacyRules, ipv4Rules, snap.PacketFilter} {
		if !p.MatchesSnapshot(p.snapshotWithRules(1, time.Now().Add(time.Hour), rules)) {
			t.Fatal("policy must still match older published snapshots")
		}
	}
}
