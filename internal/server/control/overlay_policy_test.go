package control

import (
	"crypto/ed25519"
	"net/netip"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestMemberIPv6AllocationRequiresPolicyAndSupport(t *testing.T) {
	overlay := types.Overlay{
		IPv4Pool: types.DefaultPrivateIPv4Pool,
		IPv6Pool: netip.MustParsePrefix("fd4a:9d2e:7c81:77::/64"),
	}
	request := owner.Member{NodeKey: types.PublicKey{1}}
	for _, tc := range []struct {
		name    string
		auto    bool
		support types.IPv6Support
		want    bool
	}{
		{name: "disabled", support: types.IPv6Supported},
		{name: "supported", auto: true, support: types.IPv6Supported, want: true},
		{name: "unavailable", auto: true, support: types.IPv6Unavailable},
		{name: "unreported", auto: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := owner.Policy{Overlay: overlay, AutoIPv6: tc.auto}
			record := &types.PeerNode{IPv6Support: tc.support}
			member, err := nextMember(policy, nil, record, request)
			want := netip.Addr{}
			if tc.want {
				want = overlay.PairedIPv6(member.IPv4)
			}
			if err != nil || !member.IPv4.Is4() || member.IPv6 != want {
				t.Fatalf("unexpected allocation: %+v, %v", member, err)
			}
		})
	}
}

func TestSignedPolicyExtendsIPv4AllocationBeyondOneSubnet(t *testing.T) {
	p := owner.InitialPolicy(types.Overlay{
		IPv4Pool: types.DefaultPrivateIPv4Pool,
		IPv6Pool: netip.MustParsePrefix("fd4a:9d2e:7c81:77::/64"),
	})
	autoPool := netip.PrefixFrom(p.Overlay.IPv6Pool.Addr(), 118)
	assigned := make(map[netip.Addr]bool)
	record := &types.PeerNode{IPv6Support: types.IPv6Supported}
	pub, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust := owner.NewTrust(pub, 1)
	trust.Overlay = p.Overlay
	want := map[int]string{
		1: "10.77.77.1", 253: "10.77.77.254", 254: "10.77.78.1",
		257: "10.77.78.4", 306: "10.77.78.53", 512: "10.77.79.5",
	}
	for n := 1; n <= 512; n++ {
		req := owner.Member{NodeKey: types.PublicKey{byte(n >> 8), byte(n)}}
		if n == 254 {
			if _, err := nextMember(p, nil, nil, req); err == nil {
				t.Fatal("a single /24 accepted more than 253 members")
			}
			p.Overlay.IPv4LastSubnet = types.DefaultPrivateIPv4LastSubnet
		}
		m, err := nextMember(p, nil, record, req)
		if err != nil {
			t.Fatalf("allocating member %d: %v", n, err)
		}
		if ip, ok := want[n]; ok && m.IPv4.String() != ip {
			t.Fatalf("member %d has IPv4 %v, want %s", n, m.IPv4, ip)
		}
		if !autoPool.Contains(m.IPv6) || !p.Overlay.IsMemberAddr(m.IPv6) || assigned[m.IPv6] {
			t.Fatalf("member %d has invalid or duplicate automatic IPv6 %v", n, m.IPv6)
		}
		assigned[m.IPv6] = true
		p.Members = append(p.Members, m)
	}
	for _, ip := range []string{"10.77.254.1", "10.77.255.1"} {
		req := owner.Member{NodeKey: types.PublicKey{255}, IPv4: netip.MustParseAddr(ip)}
		if _, err := nextMember(p, nil, nil, req); err == nil {
			t.Fatalf("manually assigned reserved relay address %s", ip)
		}
	}
	now := time.Now()
	snapshot, err := p.Snapshot(2, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	signed, err := owner.Sign(snapshot, signer, now)
	if err != nil {
		t.Fatal(err)
	}
	active, err := owner.Verify(trust, signed)
	if err != nil {
		t.Fatal(err)
	}
	if active.Snapshot.Overlay != p.Overlay || len(active.Snapshot.Members) != 512 {
		t.Fatalf("published range or membership was lost: %+v, %d members", active.Snapshot.Overlay, len(active.Snapshot.Members))
	}
}

func TestAutoIPv6RespectsManuallyAssignedAddresses(t *testing.T) {
	plan := types.Overlay{IPv4Pool: types.DefaultPrivateIPv4Pool, IPv6Pool: netip.MustParsePrefix("fd12:3456:789a:bcde::/64")}
	ip4 := plan.IPv4Pool.Addr().Next()
	preferred := plan.PairedIPv6(ip4)
	used := map[netip.Addr]bool{preferred: true}
	m := owner.Member{IPv4: ip4}
	if err := assignMemberAddrs(plan, &m, used, true); err != nil || m.IPv6 != preferred.Next() {
		t.Fatalf("occupied preferred IPv6: assigned %v, err=%v", m.IPv6, err)
	}
	manual := netip.MustParseAddr("fd12:3456:789a:bcde::78:23")
	m.IPv6 = manual
	if err := assignMemberAddrs(plan, &m, used, true); err != nil || m.IPv6 != manual {
		t.Fatalf("manual address outside automatic pool: assigned %v, err=%v", m.IPv6, err)
	}
	used[manual] = true
	if err := assignMemberAddrs(plan, &m, used, true); err == nil {
		t.Fatal("allowed duplicate manual IPv6")
	}
}
