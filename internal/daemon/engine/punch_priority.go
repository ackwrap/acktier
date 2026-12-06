package engine

import (
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/ackwrap/acktier/internal/daemon/nat"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	punchTierLAN        = 0
	punchTierPublicIPv6 = 1
	punchTierPublicIPv4 = 2
	punchTierOther      = 3
)

// DirectBlockReason describes why a direct peer-to-peer connection cannot be
// established without a relay or IPv6 path.
type DirectBlockReason string

const (
	DirectBlockNone                  DirectBlockReason = ""
	DirectBlockDualIPv4SymmetricNAT  DirectBlockReason = "dual_ipv4_symmetric_nat"
	DirectBlockUDPBlocked            DirectBlockReason = "udp_blocked"
)

func parseEndpointIP(addr string) (netip.Addr, bool) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return netip.Addr{}, false
	}
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return ap.Addr().Unmap().WithZone(""), true
	}
	host, _, err := net.SplitHostPort(addr)
	if err == nil {
		if ip, err := netip.ParseAddr(host); err == nil {
			return ip.Unmap().WithZone(""), true
		}
	}
	if ip, err := netip.ParseAddr(addr); err == nil {
		return ip.Unmap().WithZone(""), true
	}
	return netip.Addr{}, false
}

func isPublicIPv6Addr(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap().WithZone("")
	return ip.Is6() &&
		!ip.IsPrivate() &&
		!types.IsSpecialNonRoutableAddr(ip) &&
		ip.IsGlobalUnicast()
}

func isPublicIPv4Addr(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap().WithZone("")
	return ip.Is4() &&
		!ip.IsPrivate() &&
		!types.IsSpecialNonRoutableAddr(ip) &&
		ip.IsGlobalUnicast()
}

func endpointPunchTier(ep types.Endpoint) int {
	ip, hasIP := parseEndpointIP(ep.Addr)
	if ep.IsLAN || (hasIP && ip.IsPrivate()) {
		return punchTierLAN
	}
	if hasIP && isPublicIPv6Addr(ip) {
		return punchTierPublicIPv6
	}
	if hasIP && isPublicIPv4Addr(ip) {
		return punchTierPublicIPv4
	}
	return punchTierOther
}

func punchProtoRank(proto types.TransportProto) int {
	switch proto {
	case types.ProtoUDP:
		return 0
	case types.ProtoHY2:
		return 1
	case types.ProtoTCP:
		return 2
	case types.ProtoAnyTLS:
		return 3
	default:
		return 4
	}
}

func canonicalEndpointAddr(addr string) string {
	addr = strings.TrimSpace(addr)
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return netip.AddrPortFrom(ap.Addr().Unmap().WithZone(""), ap.Port()).String()
	}
	return addr
}

// SortCandidatesIPv6First returns a new deduplicated slice of endpoints
// ordered deterministically for IPv6-first direct punching:
//
//   - Tier 0: LAN endpoints (ep.IsLAN, RFC 1918 private IPv4, or ULA IPv6)
//   - Tier 1: Global unicast IPv6 endpoints (preferring UDP/HY2 over TCP/AnyTLS)
//   - Tier 2: Global unicast IPv4 endpoints (preferring UDP/HY2 over TCP/AnyTLS)
//   - Tier 3: Any remaining endpoints
//
// Relative input order is preserved for ties within the same tier and protocol
// so caller-supplied address preferences (such as stable over temporary IPv6)
// are retained.
func SortCandidatesIPv6First(cands []types.Endpoint) []types.Endpoint {
	if len(cands) == 0 {
		return nil
	}

	type dedupKey struct {
		proto types.TransportProto
		addr  string
	}
	seen := make(map[dedupKey]int, len(cands))
	out := make([]types.Endpoint, 0, len(cands))
	for _, ep := range cands {
		if strings.TrimSpace(ep.Addr) == "" {
			continue
		}
		key := dedupKey{
			proto: ep.Proto,
			addr:  canonicalEndpointAddr(ep.Addr),
		}
		if idx, exists := seen[key]; exists {
			if ep.IsLAN && !out[idx].IsLAN {
				out[idx].IsLAN = true
			}
			continue
		}
		seen[key] = len(out)
		out = append(out, ep)
	}
	if len(out) == 0 {
		return nil
	}

	slices.SortStableFunc(out, func(a, b types.Endpoint) int {
		if ta, tb := endpointPunchTier(a), endpointPunchTier(b); ta != tb {
			if ta < tb {
				return -1
			}
			return 1
		}
		if ra, rb := punchProtoRank(a.Proto), punchProtoRank(b.Proto); ra != rb {
			if ra < rb {
				return -1
			}
			return 1
		}
		return 0
	})
	return out
}

// SplitPunchStages partitions SortCandidatesIPv6First(cands) into LAN,
// global IPv6, and global IPv4 (plus any remaining fallback) groups so Stage 1
// can punch LAN/IPv6 immediately and Stage 2 can follow with IPv4 if Stage 1
// has not yet established a direct path.
func SplitPunchStages(cands []types.Endpoint) (lan, ipv6, ipv4 []types.Endpoint) {
	sorted := SortCandidatesIPv6First(cands)
	for _, ep := range sorted {
		switch endpointPunchTier(ep) {
		case punchTierLAN:
			lan = append(lan, ep)
		case punchTierPublicIPv6:
			ipv6 = append(ipv6, ep)
		default:
			ipv4 = append(ipv4, ep)
		}
	}
	return lan, ipv6, ipv4
}

// HasPublicIPv6Endpoint reports whether any candidate in cands carries a
// global unicast (non-ULA, non-link-local, non-loopback) IPv6 address.
func HasPublicIPv6Endpoint(cands []types.Endpoint) bool {
	for _, ep := range cands {
		if ip, ok := parseEndpointIP(ep.Addr); ok && isPublicIPv6Addr(ip) {
			return true
		}
	}
	return false
}

// DiagnoseDirectBlock diagnoses fast-fail direct connectivity blockers when
// neither a dual-stack public IPv6 path nor a peer mesh relay can bridge the
// two nodes.
func DiagnoseDirectBlock(localHasPublicV6, peerHasPublicV6 bool, localKind, peerKind nat.Kind, hasMeshRelay bool) DirectBlockReason {
	if hasMeshRelay {
		return DirectBlockNone
	}
	if localHasPublicV6 && peerHasPublicV6 {
		return DirectBlockNone
	}
	if localKind == nat.KindUDPBlocked || peerKind == nat.KindUDPBlocked {
		return DirectBlockUDPBlocked
	}
	if localKind == nat.KindSymmetric && peerKind == nat.KindSymmetric {
		return DirectBlockDualIPv4SymmetricNAT
	}
	return DirectBlockNone
}
