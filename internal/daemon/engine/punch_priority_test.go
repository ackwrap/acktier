package engine

import (
	"slices"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/nat"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestSortCandidatesIPv6First(t *testing.T) {
	epV4TCP := types.Endpoint{Proto: types.ProtoTCP, Addr: "203.0.113.10:51820"}
	epV4AnyTLS := types.Endpoint{Proto: types.ProtoAnyTLS, Addr: "203.0.113.10:51822"}
	epV4UDP := types.Endpoint{Proto: types.ProtoUDP, Addr: "203.0.113.10:51820"}
	epV4HY2 := types.Endpoint{Proto: types.ProtoHY2, Addr: "203.0.113.10:51821"}

	epV6TCP := types.Endpoint{Proto: types.ProtoTCP, Addr: "[2409:8a00::1]:51820"}
	epV6AnyTLS := types.Endpoint{Proto: types.ProtoAnyTLS, Addr: "[2409:8a00::1]:51822"}
	epV6UDP := types.Endpoint{Proto: types.ProtoUDP, Addr: "[2409:8a00::1]:51820"}
	epV6HY2 := types.Endpoint{Proto: types.ProtoHY2, Addr: "[2409:8a00::1]:51821"}

	epLANV4TCP := types.Endpoint{Proto: types.ProtoTCP, Addr: "192.168.1.20:51820"}
	epLANV4UDP := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.168.1.20:51820", IsLAN: true}
	epLANULA := types.Endpoint{Proto: types.ProtoHY2, Addr: "[fd7a:115c:a1e0::2]:51821"}
	epExplicitLAN := types.Endpoint{Proto: types.ProtoAnyTLS, Addr: "198.51.100.5:51822", IsLAN: true}

	epOtherHost := types.Endpoint{Proto: types.ProtoUDP, Addr: "peer.example.com:51820"}

	input := []types.Endpoint{
		epOtherHost,
		epV4AnyTLS,
		epV4TCP,
		epV4HY2,
		epV4UDP,
		// Duplicate with non-canonical IPv6 spelling should deduplicate.
		{Proto: types.ProtoUDP, Addr: "[2409:8a00:0000::1]:51820"},
		epV6AnyTLS,
		epV6TCP,
		epV6HY2,
		epV6UDP,
		epLANV4TCP,
		epExplicitLAN,
		epLANULA,
		epLANV4UDP,
		// Duplicate LAN endpoint should deduplicate.
		{Proto: types.ProtoUDP, Addr: "192.168.1.20:51820"},
	}

	got := SortCandidatesIPv6First(input)
	want := []types.Endpoint{
		// Tier 0: LAN (UDP -> HY2 -> TCP -> AnyTLS)
		epLANV4UDP,
		epLANULA,
		epLANV4TCP,
		epExplicitLAN,
		// Tier 1: Global IPv6 (UDP -> HY2 -> TCP -> AnyTLS)
		{Proto: types.ProtoUDP, Addr: "[2409:8a00:0000::1]:51820"},
		epV6HY2,
		epV6TCP,
		epV6AnyTLS,
		// Tier 2: Global IPv4 (UDP -> HY2 -> TCP -> AnyTLS)
		epV4UDP,
		epV4HY2,
		epV4TCP,
		epV4AnyTLS,
		// Tier 3: Remaining
		epOtherHost,
	}

	if !slices.Equal(got, want) {
		t.Fatalf("SortCandidatesIPv6First() mismatch:\ngot:  %#v\nwant: %#v", got, want)
	}
}

func TestSplitPunchStages(t *testing.T) {
	epLAN := types.Endpoint{Proto: types.ProtoUDP, Addr: "10.0.0.5:51820", IsLAN: true}
	epULA := types.Endpoint{Proto: types.ProtoHY2, Addr: "[fd00::5]:51821"}
	epV6UDP := types.Endpoint{Proto: types.ProtoUDP, Addr: "[2606:4700::1]:51820"}
	epV6TCP := types.Endpoint{Proto: types.ProtoTCP, Addr: "[2606:4700::1]:51820"}
	epV4HY2 := types.Endpoint{Proto: types.ProtoHY2, Addr: "198.51.100.10:51821"}
	epV4UDP := types.Endpoint{Proto: types.ProtoUDP, Addr: "198.51.100.10:51820"}

	lan, ipv6, ipv4 := SplitPunchStages([]types.Endpoint{
		epV4HY2,
		epV6TCP,
		epULA,
		epV4UDP,
		epV6UDP,
		epLAN,
	})

	if !slices.Equal(lan, []types.Endpoint{epLAN, epULA}) {
		t.Fatalf("lan = %#v, want [%v %v]", lan, epLAN, epULA)
	}
	if !slices.Equal(ipv6, []types.Endpoint{epV6UDP, epV6TCP}) {
		t.Fatalf("ipv6 = %#v, want [%v %v]", ipv6, epV6UDP, epV6TCP)
	}
	if !slices.Equal(ipv4, []types.Endpoint{epV4UDP, epV4HY2}) {
		t.Fatalf("ipv4 = %#v, want [%v %v]", ipv4, epV4UDP, epV4HY2)
	}

	if !HasPublicIPv6Endpoint([]types.Endpoint{epLAN, epV4UDP, epV6TCP}) {
		t.Fatalf("expected HasPublicIPv6Endpoint to be true for global IPv6 endpoint")
	}
	if HasPublicIPv6Endpoint([]types.Endpoint{
		epLAN,
		epULA,
		epV4UDP,
		{Proto: types.ProtoUDP, Addr: "[fe80::1]:51820"},
		{Proto: types.ProtoUDP, Addr: "[::1]:51820"},
	}) {
		t.Fatalf("expected HasPublicIPv6Endpoint to be false for LAN/ULA/link-local/loopback/IPv4 endpoints")
	}
}

func TestDiagnoseDirectBlock(t *testing.T) {
	tests := []struct {
		name             string
		localHasPublicV6 bool
		peerHasPublicV6  bool
		localKind        nat.Kind
		peerKind         nat.Kind
		hasMeshRelay     bool
		want             DirectBlockReason
	}{
		{
			name:             "dual IPv4 symmetric NAT without IPv6 and without mesh relay",
			localHasPublicV6: false,
			peerHasPublicV6:  false,
			localKind:        nat.KindSymmetric,
			peerKind:         nat.KindSymmetric,
			hasMeshRelay:     false,
			want:             DirectBlockDualIPv4SymmetricNAT,
		},
		{
			name:             "dual IPv4 symmetric NAT saved by dual-stack public IPv6",
			localHasPublicV6: true,
			peerHasPublicV6:  true,
			localKind:        nat.KindSymmetric,
			peerKind:         nat.KindSymmetric,
			hasMeshRelay:     false,
			want:             DirectBlockNone,
		},
		{
			name:             "dual IPv4 symmetric NAT bridged by mesh relay",
			localHasPublicV6: false,
			peerHasPublicV6:  false,
			localKind:        nat.KindSymmetric,
			peerKind:         nat.KindSymmetric,
			hasMeshRelay:     true,
			want:             DirectBlockNone,
		},
		{
			name:             "cone plus symmetric is punchable",
			localHasPublicV6: false,
			peerHasPublicV6:  false,
			localKind:        nat.KindCone,
			peerKind:         nat.KindSymmetric,
			hasMeshRelay:     false,
			want:             DirectBlockNone,
		},
		{
			name:             "symmetric plus cone is punchable",
			localHasPublicV6: false,
			peerHasPublicV6:  false,
			localKind:        nat.KindSymmetric,
			peerKind:         nat.KindCone,
			hasMeshRelay:     false,
			want:             DirectBlockNone,
		},
		{
			name:             "single-side IPv6 local only with dual symmetric still blocked",
			localHasPublicV6: true,
			peerHasPublicV6:  false,
			localKind:        nat.KindSymmetric,
			peerKind:         nat.KindSymmetric,
			hasMeshRelay:     false,
			want:             DirectBlockDualIPv4SymmetricNAT,
		},
		{
			name:             "single-side IPv6 peer only with dual symmetric still blocked",
			localHasPublicV6: false,
			peerHasPublicV6:  true,
			localKind:        nat.KindSymmetric,
			peerKind:         nat.KindSymmetric,
			hasMeshRelay:     false,
			want:             DirectBlockDualIPv4SymmetricNAT,
		},
		{
			name:             "local UDP blocked without dual IPv6 and without mesh relay",
			localHasPublicV6: false,
			peerHasPublicV6:  false,
			localKind:        nat.KindUDPBlocked,
			peerKind:         nat.KindCone,
			hasMeshRelay:     false,
			want:             DirectBlockUDPBlocked,
		},
		{
			name:             "peer UDP blocked without dual IPv6 and without mesh relay",
			localHasPublicV6: true,
			peerHasPublicV6:  false,
			localKind:        nat.KindPublic,
			peerKind:         nat.KindUDPBlocked,
			hasMeshRelay:     false,
			want:             DirectBlockUDPBlocked,
		},
		{
			name:             "UDP blocked mitigated by dual IPv6",
			localHasPublicV6: true,
			peerHasPublicV6:  true,
			localKind:        nat.KindUDPBlocked,
			peerKind:         nat.KindCone,
			hasMeshRelay:     false,
			want:             DirectBlockNone,
		},
		{
			name:             "UDP blocked mitigated by mesh relay",
			localHasPublicV6: false,
			peerHasPublicV6:  false,
			localKind:        nat.KindUDPBlocked,
			peerKind:         nat.KindSymmetric,
			hasMeshRelay:     true,
			want:             DirectBlockNone,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := DiagnoseDirectBlock(tc.localHasPublicV6, tc.peerHasPublicV6, tc.localKind, tc.peerKind, tc.hasMeshRelay)
			if got != tc.want {
				t.Fatalf("DiagnoseDirectBlock(%v, %v, %v, %v, %v) = %q, want %q",
					tc.localHasPublicV6, tc.peerHasPublicV6, tc.localKind, tc.peerKind, tc.hasMeshRelay, got, tc.want)
			}
		})
	}
}
