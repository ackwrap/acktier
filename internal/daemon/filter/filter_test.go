package filter

import (
	"net/netip"
	"sync"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestReplacingPolicyRevokesTrackedReplies(t *testing.T) {
	f := New()
	a := netip.MustParseAddr("100.64.0.1")
	b := netip.MustParseAddr("100.64.0.2")
	allow := []types.FilterRule{{
		Action: types.FilterAccept, IPProto: pktutil.ProtoTCP,
		SrcPrefixes:  []netip.Prefix{netip.PrefixFrom(a, 32)},
		DstPrefixes:  []netip.Prefix{netip.PrefixFrom(b, 32)},
		DstPortStart: 443, DstPortEnd: 443,
	}}
	deny := []types.FilterRule{{Action: types.FilterDrop}}
	out := pktutil.BuildTCPPacket(a, b, 40000, 443, 1, 0, pktutil.TCPFlagSYN, 4096, nil)
	reply := pktutil.BuildTCPPacket(b, a, 443, 40000, 1, 2, pktutil.TCPFlagSYN|pktutil.TCPFlagACK, 4096, nil)
	f.SetRules(allow)
	if !f.AllowOutbound(out) || !f.AllowInbound(reply) || f.AllowOutbound(reply) {
		t.Fatal("return path was not tracked in the correct direction")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				f.AllowOutbound(out)
			}
		})
	}
	f.SetRules(deny)
	wg.Wait()
	if f.AllowInbound(reply) || f.AllowOutbound(out) {
		t.Fatal("replaced policy left an obsolete connection entry")
	}
}

func TestRelatedICMPFollowsTCPPolicy(t *testing.T) {
	local := netip.MustParseAddr("100.64.0.10")
	remote := netip.MustParseAddr("203.0.113.9")
	f := New()
	f.SetRules([]types.FilterRule{{
		Action: types.FilterAccept, IPProto: pktutil.ProtoTCP,
		SrcPrefixes: []netip.Prefix{netip.PrefixFrom(local, 32)}, DstPrefixes: []netip.Prefix{netip.PrefixFrom(remote, 32)},
		DstPortStart: 443, DstPortEnd: 443,
	}})
	data := pktutil.BuildTCPPacket(local, remote, 42424, 443, 1, 1, pktutil.TCPFlagACK, 16384, make([]byte, 1500))
	tooBig := pktutil.BuildPacketTooBig(data, 1280)
	if f.AllowInbound(tooBig) || !f.AllowOutbound(data) || !f.AllowInbound(tooBig) || f.AllowOutbound(tooBig) {
		t.Fatal("ICMP error did not follow the originating flow and direction")
	}
	f.SetRules([]types.FilterRule{{Action: types.FilterDrop}})
	if f.AllowInbound(tooBig) {
		t.Fatal("ICMP error survived flow revocation")
	}
}

func TestAuthorizedMembersCanPingByDefault(t *testing.T) {
	ip := netip.MustParseAddr
	self := types.PeerNode{IPv4: ip("10.77.77.1"), IPv6: ip("fd7a:115c:a1e0::1")}
	peer := types.PeerNode{IPv4: ip("10.77.77.2"), IPv6: ip("fd7a:115c:a1e0::2")}
	all := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	fallback := types.FilterRule{Action: types.FilterDrop, SrcPrefixes: all, DstPrefixes: all}
	f := New()
	f.SetNodeRules([]types.FilterRule{fallback}, self, []types.PeerNode{peer})

	for _, tc := range []struct {
		local, remote netip.Addr
		request       byte
		reply         byte
	}{
		{self.IPv4, peer.IPv4, 8, 0},
		{self.IPv6, peer.IPv6, 128, 129},
	} {
		if !f.AllowOutbound(icmpTestPacket(tc.local, tc.remote, tc.request)) ||
			!f.AllowInbound(icmpTestPacket(tc.remote, tc.local, tc.reply)) ||
			!f.AllowInbound(icmpTestPacket(tc.remote, tc.local, tc.request)) ||
			!f.AllowOutbound(icmpTestPacket(tc.local, tc.remote, tc.reply)) {
			t.Fatalf("default Echo should work both ways for %s and %s", tc.local, tc.remote)
		}
	}
	if f.AllowOutbound(icmpTestPacket(self.IPv4, ip("10.77.77.3"), 8)) ||
		f.AllowOutbound(icmpTestPacket(self.IPv4, ip("192.168.100.1"), 8)) ||
		f.AllowOutbound(icmpTestPacket(self.IPv4, ip("1.1.1.1"), 8)) ||
		f.AllowInbound(icmpTestPacket(peer.IPv4, self.IPv4, 5)) ||
		f.AllowOutbound(pktutil.BuildUDPPacket(self.IPv4, peer.IPv4, 42000, 53, nil)) {
		t.Fatal("the default Echo rule matched unrelated traffic")
	}

	deny := fallback
	deny.DstPortEnd = 65535 // An authored wildcard followed by the compiler's fallback.
	f.SetNodeRules([]types.FilterRule{deny, fallback}, self, []types.PeerNode{peer})
	if f.AllowOutbound(icmpTestPacket(self.IPv4, peer.IPv4, 8)) ||
		f.AllowInbound(icmpTestPacket(peer.IPv4, self.IPv4, 0)) {
		t.Fatal("default Echo bypassed an explicit deny")
	}
	f.SetNodeRules([]types.FilterRule{fallback}, self, []types.PeerNode{peer})
	f.SetNodeRules([]types.FilterRule{fallback}, self, nil)
	if f.AllowInbound(icmpTestPacket(peer.IPv4, self.IPv4, 8)) {
		t.Fatal("default Echo survived peer revocation with unchanged ACLs")
	}
	f.SetRules([]types.FilterRule{fallback})
	if f.AllowOutbound(icmpTestPacket(self.IPv4, peer.IPv4, 8)) {
		t.Fatal("a bare deny-all policy should not enable default Echo")
	}
}

func icmpTestPacket(src, dst netip.Addr, kind byte) []byte {
	raw := pktutil.BuildUDPPacket(src, dst, 42, 43, nil)
	offset := 20
	if src.Is4() {
		raw[9] = pktutil.ProtoICMPv4
	} else {
		offset = 40
		raw[6] = pktutil.ProtoICMPv6
	}
	clear(raw[offset:])
	raw[offset] = kind
	return raw
}

func TestAllowsExitAccess(t *testing.T) {
	ip := netip.MustParseAddr
	pfx := netip.MustParsePrefix
	self := types.PeerNode{IPv4: ip("10.77.77.8"), IPv6: ip("fd77::8")}
	exit := types.PeerNode{
		IPv4:           ip("10.77.77.5"),
		IPv6:           ip("fd77::5"),
		ApprovedRoutes: []netip.Prefix{pfx("0.0.0.0/0"), pfx("::/0")},
	}
	denyAll := types.FilterRule{
		Action:      types.FilterDrop,
		SrcPrefixes: []netip.Prefix{pfx("0.0.0.0/0"), pfx("::/0")},
		DstPrefixes: []netip.Prefix{pfx("0.0.0.0/0"), pfx("::/0")},
	}
	meshOnly := types.FilterRule{
		Action:      types.FilterAccept,
		SrcPrefixes: []netip.Prefix{pfx("10.77.77.0/24")},
		DstPrefixes: []netip.Prefix{pfx("10.77.77.0/24")},
	}
	allowInternet := types.FilterRule{
		Action:       types.FilterAccept,
		IPProto:      pktutil.ProtoTCP,
		SrcPrefixes:  []netip.Prefix{pfx("10.77.77.8/32")},
		DstPrefixes:  []netip.Prefix{pfx("1.0.0.0/8"), pfx("128.0.0.0/1")},
		DstPortStart: 443,
		DstPortEnd:   443,
	}
	allowExitDNS := types.FilterRule{
		Action:       types.FilterAccept,
		IPProto:      pktutil.ProtoUDP,
		SrcPrefixes:  []netip.Prefix{pfx("10.77.77.8/32")},
		DstPrefixes:  []netip.Prefix{pfx("10.77.77.5/32")},
		DstPortStart: 53,
		DstPortEnd:   53,
	}

	f := New()
	// Unapproved exit route fails immediately.
	if approved, _, _ := f.AllowsExitAccess(self, types.PeerNode{IPv4: exit.IPv4}); approved {
		t.Fatal("peer without default approved route should not be reported as exit-approved")
	}

	// Deny-all blocks both Internet and DNS.
	f.SetRules([]types.FilterRule{denyAll})
	if approved, netOK, dnsOK := f.AllowsExitAccess(self, exit); !approved || netOK || dnsOK {
		t.Fatalf("denyAll: got approved=%v netOK=%v dnsOK=%v", approved, netOK, dnsOK)
	}

	// Mesh-only allows exit DNS (same overlay) but blocks public Internet.
	f.SetRules([]types.FilterRule{meshOnly, denyAll})
	if approved, netOK, dnsOK := f.AllowsExitAccess(self, exit); !approved || netOK || !dnsOK {
		t.Fatalf("meshOnly: got approved=%v netOK=%v dnsOK=%v", approved, netOK, dnsOK)
	}

	// Internet-only without UDP/53 reports internetOK=true, dnsOK=false.
	f.SetRules([]types.FilterRule{allowInternet, denyAll})
	if approved, netOK, dnsOK := f.AllowsExitAccess(self, exit); !approved || !netOK || dnsOK {
		t.Fatalf("internetOnly: got approved=%v netOK=%v dnsOK=%v", approved, netOK, dnsOK)
	}

	// Both Internet and exit DNS allowed.
	f.SetRules([]types.FilterRule{allowInternet, allowExitDNS, denyAll})
	if approved, netOK, dnsOK := f.AllowsExitAccess(self, exit); !approved || !netOK || !dnsOK {
		t.Fatalf("fullExit: got approved=%v netOK=%v dnsOK=%v", approved, netOK, dnsOK)
	}

	// Leading drop rule shadowing Internet rule still reports internetOK=false while keeping exit DNS allowed.
	dropInternet := types.FilterRule{
		Action:      types.FilterDrop,
		SrcPrefixes: []netip.Prefix{pfx("10.77.77.8/32")},
		DstPrefixes: []netip.Prefix{pfx("1.0.0.0/8"), pfx("128.0.0.0/1")},
	}
	f.SetRules([]types.FilterRule{dropInternet, allowInternet, allowExitDNS, denyAll})
	if approved, netOK, dnsOK := f.AllowsExitAccess(self, exit); !approved || netOK || !dnsOK {
		t.Fatalf("shadowedDrop: got approved=%v netOK=%v dnsOK=%v", approved, netOK, dnsOK)
	}
}
