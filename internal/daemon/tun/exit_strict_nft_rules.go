package tun

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/ackwrap/acktier/internal/daemon/underlay"
)

const (
	exitStrictFirewallTable   = "acktier_exit_strict"
	exitStrictFirewallOwner   = "AckTier strict exit bypass guard"
	exitStrictFirewallTableL2 = "acktier_exit_strict_l2"
	exitStrictFirewallOwnerL2 = "AckTier strict exit L2 bypass guard"
	exitStrictIPTablesChain   = "ACKTIER_EXIT_STRICT"
)

type strictL2Interface struct {
	Name  string
	Index int
}

func buildNFTStrictOutputProgram(tunIndex int, v4, v6 []netip.Prefix) string {
	var b strings.Builder
	fmt.Fprintf(&b, "create table inet %s { comment %q; }\n", exitStrictFirewallTable, exitStrictFirewallOwner)
	fmt.Fprintf(&b, "add chain inet %s output { type filter hook output priority filter; policy accept; }\n", exitStrictFirewallTable)
	fmt.Fprintf(&b, "add rule inet %s output oifname \"lo\" return\n", exitStrictFirewallTable)
	fmt.Fprintf(&b, "add rule inet %s output oif %d return\n", exitStrictFirewallTable, tunIndex)
	fmt.Fprintf(&b, "add rule inet %s output meta mark & %#x != 0 return\n", exitStrictFirewallTable, underlay.SocketMark)
	fmt.Fprintf(&b, "add rule inet %s output udp sport 68 udp dport 67 return\n", exitStrictFirewallTable)
	fmt.Fprintf(&b, "add rule inet %s output udp sport 546 udp dport 547 return\n", exitStrictFirewallTable)
	fmt.Fprintf(&b, "add rule inet %s output icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } return\n", exitStrictFirewallTable)
	if len(v4) > 0 {
		fmt.Fprintf(&b, "add rule inet %s output ip daddr { %s } return\n", exitStrictFirewallTable, joinPrefixes(v4))
	}
	if len(v6) > 0 {
		fmt.Fprintf(&b, "add rule inet %s output ip6 daddr { %s } return\n", exitStrictFirewallTable, joinPrefixes(v6))
	}
	fmt.Fprintf(&b, "add rule inet %s output drop\n", exitStrictFirewallTable)
	return b.String()
}

// buildNFTL2OnlyOutputProgram blocks L2-scoped IPv4/IPv6 broadcast, multicast
// (mDNS, LLMNR, SSDP, NetBIOS), and link-local egress on physical interfaces
// while leaving normal unicast traffic unaffected when only BlockL2Outbound is set.
func buildNFTL2OnlyOutputProgram(tunIndex int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "create table inet %s { comment %q; }\n", exitStrictFirewallTable, exitStrictFirewallOwner)
	fmt.Fprintf(&b, "add chain inet %s output { type filter hook output priority filter; policy accept; }\n", exitStrictFirewallTable)
	fmt.Fprintf(&b, "add rule inet %s output oifname \"lo\" return\n", exitStrictFirewallTable)
	fmt.Fprintf(&b, "add rule inet %s output oif %d return\n", exitStrictFirewallTable, tunIndex)
	fmt.Fprintf(&b, "add rule inet %s output meta mark & %#x != 0 return\n", exitStrictFirewallTable, underlay.SocketMark)
	fmt.Fprintf(&b, "add rule inet %s output udp sport 68 udp dport 67 return\n", exitStrictFirewallTable)
	fmt.Fprintf(&b, "add rule inet %s output udp sport 546 udp dport 547 return\n", exitStrictFirewallTable)
	fmt.Fprintf(&b, "add rule inet %s output icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } return\n", exitStrictFirewallTable)
	fmt.Fprintf(&b, "add rule inet %s output ip daddr { %s } drop\n", exitStrictFirewallTable, joinPrefixes(strictBaseV4))
	fmt.Fprintf(&b, "add rule inet %s output ip6 daddr { %s } drop\n", exitStrictFirewallTable, joinPrefixes(strictBaseV6))
	return b.String()
}

// buildNFTStrictL2Program generates a Linux netdev egress table that drops
// unauthorized L2-only frames (LLDP, CDP, STP, custom EtherTypes, non-gateway
// ARP scans) and, when BlockDirectBypass/ExitNoFallback is enabled, also drops
// raw AF_PACKET IPv4/IPv6 bypasses.
func buildNFTStrictL2Program(plan RoutePlan, ifaces []strictL2Interface, v4, v6 []netip.Prefix) string {
	if len(ifaces) == 0 {
		return ""
	}
	strict := plan.BlockDirectBypass || plan.ExitNoFallback
	allowWideARP := plan.AllowLAN && !plan.BlockL2Outbound
	var b strings.Builder
	fmt.Fprintf(&b, "create table netdev %s { comment %q; }\n", exitStrictFirewallTableL2, exitStrictFirewallOwnerL2)
	for i, iface := range ifaces {
		chain := fmt.Sprintf("egress_%d", i)
		fmt.Fprintf(&b, "add chain netdev %s %s { type filter hook egress device %q priority 0; policy accept; }\n",
			exitStrictFirewallTableL2, chain, iface.Name)
		// Permit EAPOL (0x888e) so WPA2/WPA3 Wi-Fi and 802.1X links do not drop on rekey.
		fmt.Fprintf(&b, "add rule netdev %s %s meta protocol 0x888e accept\n", exitStrictFirewallTableL2, chain)
		if allowWideARP {
			fmt.Fprintf(&b, "add rule netdev %s %s meta protocol arp accept\n", exitStrictFirewallTableL2, chain)
		} else {
			writeStrictL2ARPRules(&b, chain, strictL2AllowedARPPrefixes(plan, iface.Index, v4))
		}
		fmt.Fprintf(&b, "add rule netdev %s %s meta mark & %#x != 0 accept\n", exitStrictFirewallTableL2, chain, underlay.SocketMark)
		fmt.Fprintf(&b, "add rule netdev %s %s udp sport 68 udp dport 67 accept\n", exitStrictFirewallTableL2, chain)
		fmt.Fprintf(&b, "add rule netdev %s %s udp sport 546 udp dport 547 accept\n", exitStrictFirewallTableL2, chain)
		fmt.Fprintf(&b, "add rule netdev %s %s icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept\n", exitStrictFirewallTableL2, chain)
		if strict {
			if len(v4) > 0 {
				fmt.Fprintf(&b, "add rule netdev %s %s ip daddr { %s } accept\n", exitStrictFirewallTableL2, chain, joinPrefixes(v4))
			}
			if len(v6) > 0 {
				fmt.Fprintf(&b, "add rule netdev %s %s ip6 daddr { %s } accept\n", exitStrictFirewallTableL2, chain, joinPrefixes(v6))
			}
		} else {
			// BlockL2Outbound only: drop L2-scoped broadcast/multicast/link-local IP
			// packets and non-IP L2 frames, while permitting normal unicast IPv4/IPv6.
			fmt.Fprintf(&b, "add rule netdev %s %s ip daddr { %s } drop\n", exitStrictFirewallTableL2, chain, joinPrefixes(strictBaseV4))
			fmt.Fprintf(&b, "add rule netdev %s %s ip6 daddr { %s } drop\n", exitStrictFirewallTableL2, chain, joinPrefixes(strictBaseV6))
			fmt.Fprintf(&b, "add rule netdev %s %s meta protocol { ip, ip6 } accept\n", exitStrictFirewallTableL2, chain)
		}
		fmt.Fprintf(&b, "add rule netdev %s %s drop\n", exitStrictFirewallTableL2, chain)
	}
	return b.String()
}

// strictL2AllowedARPPrefixes returns the minimal IPv4 ARP target addresses
// required on a physical interface when wide LAN ARP is disallowed: IPv4
// next-hop gateways on that interface, plus on-link underlay peers and explicit
// ExitBypass destinations falling within its connected IPv4 prefixes.
func strictL2AllowedARPPrefixes(plan RoutePlan, ifIndex int, allowedV4 []netip.Prefix) []netip.Prefix {
	seen := make(map[netip.Prefix]bool)
	var out []netip.Prefix
	add := func(p netip.Prefix) {
		p = p.Masked()
		if !p.IsValid() || !p.Addr().Is4() || p.Bits() == 0 || seen[p] {
			return
		}
		seen[p] = true
		out = append(out, p)
	}

	var connectedV4 []netip.Prefix
	for _, route := range plan.Physical {
		if route.Interface != ifIndex {
			continue
		}
		gw := route.Gateway.Unmap()
		if gw.IsValid() && gw.Is4() && !gw.IsUnspecified() {
			add(netip.PrefixFrom(gw, 32))
		}
		prefix := route.Prefix.Masked()
		if route.Connected() && prefix.IsValid() && prefix.Addr().Is4() && prefix.Bits() > 0 {
			connectedV4 = append(connectedV4, prefix)
		}
	}
	if len(connectedV4) > 0 {
		for _, peer := range plan.UnderlayPeers {
			peer = peer.Unmap()
			if !peer.IsValid() || !peer.Is4() || peer.IsLoopback() {
				continue
			}
			for _, conn := range connectedV4 {
				if conn.Contains(peer) {
					add(netip.PrefixFrom(peer, 32))
					break
				}
			}
		}
		for _, allowed := range allowedV4 {
			allowed = allowed.Masked()
			if !allowed.IsValid() || !allowed.Addr().Is4() || allowed.Bits() == 0 {
				continue
			}
			for _, conn := range connectedV4 {
				if !conn.Overlaps(allowed) {
					continue
				}
				if conn.Bits() > allowed.Bits() {
					add(conn)
				} else {
					add(allowed)
				}
			}
		}
	}

	slices.SortFunc(out, func(a, b netip.Prefix) int {
		return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
	})
	return out
}

func writeStrictL2ARPRules(b *strings.Builder, chain string, targets []netip.Prefix) {
	if len(targets) == 0 {
		return
	}
	var hosts []string
	var cidrs []netip.Prefix
	for _, p := range targets {
		if p.IsSingleIP() {
			hosts = append(hosts, p.Addr().String())
		} else {
			cidrs = append(cidrs, p)
		}
	}
	if len(hosts) > 0 {
		fmt.Fprintf(b, "add rule netdev %s %s arp operation { request, reply } arp daddr ip { %s } accept\n",
			exitStrictFirewallTableL2, chain, strings.Join(hosts, ", "))
	}
	for _, cidr := range cidrs {
		fmt.Fprintf(b, "add rule netdev %s %s arp operation { request, reply } arp daddr ip %s accept\n",
			exitStrictFirewallTableL2, chain, cidr.String())
	}
}

func joinPrefixes(prefixes []netip.Prefix) string {
	parts := make([]string, len(prefixes))
	for i, p := range prefixes {
		parts[i] = p.String()
	}
	return strings.Join(parts, ", ")
}
