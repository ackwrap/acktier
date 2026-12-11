package tun

import (
	"cmp"
	"net/netip"
	"slices"

	"github.com/ackwrap/acktier/internal/daemon/underlay"
)

// exitLANPaths projects physical routes onto connected LANs and explicit exceptions.
// Physical routes arrive in underlay order: longest prefix, then lowest metric.
func exitLANPaths(plan RoutePlan) []underlay.Route {
	if !plan.Exit || (!plan.AllowLAN && len(plan.ExitBypass) == 0) {
		return nil
	}
	protected := plan.Overlay.IPv4Prefixes()
	_, pool6 := plan.Overlay.Pools()
	protected = append(protected, pool6)
	for _, p := range plan.Prefixes {
		if p.Bits() > 0 {
			protected = append(protected, p.Masked())
		}
	}

	var paths []underlay.Route
	seen := make(map[netip.Prefix]bool)
	for _, physical := range plan.Physical {
		prefix := physical.Prefix.Masked()
		if !prefix.IsValid() || physical.Interface <= 0 {
			continue
		}
		var candidates []netip.Prefix
		if plan.AllowLAN && prefix.Bits() > 0 && physical.Connected() && !plan.Overlay.OverlapsOrSpecial(prefix) {
			candidates = append(candidates, prefix)
		}
		for _, bypass := range plan.ExitBypass {
			bypass = bypass.Masked()
			if prefix.Overlaps(bypass) {
				if prefix.Bits() > bypass.Bits() {
					bypass = prefix
				}
				candidates = append(candidates, bypass)
			}
		}
		for _, candidate := range candidates {
			for _, allowed := range prefixOutside(candidate, protected) {
				if seen[allowed] {
					continue
				}
				seen[allowed] = true
				path := physical
				path.Prefix = allowed
				paths = append(paths, path)
			}
		}
	}
	return paths
}

func exitLANPrefixes(plan RoutePlan) []netip.Prefix {
	var prefixes []netip.Prefix
	for _, path := range exitLANPaths(plan) {
		prefixes = append(prefixes, path.Prefix)
	}
	return prefixes
}

func prefixOutside(prefix netip.Prefix, excluded []netip.Prefix) []netip.Prefix {
	remaining := []netip.Prefix{prefix}
	for _, block := range excluded {
		if len(remaining) == 0 {
			break
		}
		if !prefix.Overlaps(block) {
			continue
		}
		var next []netip.Prefix
		for _, part := range remaining {
			next = appendPrefixOutside(next, part, block)
		}
		remaining = next
	}
	return remaining
}

func appendPrefixOutside(out []netip.Prefix, prefix, excluded netip.Prefix) []netip.Prefix {
	if !prefix.Overlaps(excluded) {
		return append(out, prefix)
	}
	if excluded.Bits() <= prefix.Bits() {
		return out
	}
	halves := splitPrefix(prefix)
	out = appendPrefixOutside(out, halves[0], excluded)
	return appendPrefixOutside(out, halves[1], excluded)
}

var (
	strictBaseV4 = []netip.Prefix{
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("255.255.255.255/32"),
	}
	strictBaseV6 = []netip.Prefix{
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("ff00::/8"),
	}
	strictLANPrivateV4 = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
	}
	strictLANPrivateV6 = []netip.Prefix{
		netip.MustParsePrefix("fc00::/7"),
	}
)

// strictExitBypassPrefixes computes the non-tunnel destination prefixes permitted
// to leave physical interfaces while strict direct-bypass blocking is active.
// Local link/multicast/broadcast, connected LANs and RFC1918/ULA (when AllowLAN
// is enabled), and explicit ExitBypass CIDRs are allowed, while AckTier overlay
// pools and approved remote subnets are strictly excluded.
func strictExitBypassPrefixes(plan RoutePlan) (v4, v6 []netip.Prefix) {
	protected := plan.Overlay.IPv4Prefixes()
	_, pool6 := plan.Overlay.Pools()
	protected = append(protected, pool6)
	for _, p := range plan.Prefixes {
		if p.Bits() > 0 {
			protected = append(protected, p.Masked())
		}
	}

	seenV4 := make(map[netip.Prefix]bool)
	seenV6 := make(map[netip.Prefix]bool)
	add := func(p netip.Prefix) {
		p = p.Masked()
		if !p.IsValid() || p.Bits() == 0 {
			return
		}
		if p.Addr().Is4() {
			if !seenV4[p] {
				seenV4[p] = true
				v4 = append(v4, p)
			}
			return
		}
		if !seenV6[p] {
			seenV6[p] = true
			v6 = append(v6, p)
		}
	}

	for _, p := range strictBaseV4 {
		add(p)
	}
	for _, p := range strictBaseV6 {
		add(p)
	}
	for _, p := range exitLANPrefixes(plan) {
		add(p)
	}
	if plan.AllowLAN {
		for _, p := range strictLANPrivateV4 {
			for _, allowed := range prefixOutside(p, protected) {
				add(allowed)
			}
		}
		for _, p := range strictLANPrivateV6 {
			for _, allowed := range prefixOutside(p, protected) {
				add(allowed)
			}
		}
	}

	sortPrefixes := func(list []netip.Prefix) {
		slices.SortFunc(list, func(a, b netip.Prefix) int {
			return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
		})
	}
	sortPrefixes(v4)
	sortPrefixes(v6)
	return v4, v6
}
