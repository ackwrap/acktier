package kernelforward

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/pkg/types"
)

func firewall(routes []netip.Prefix, acl []types.FilterRule, protected netip.Addr, overlay types.Overlay, v4WasOff, v6WasOff bool) string {
	_, v6 := overlay.Pools()
	v4 := matchingPrefixes(overlay.IPv4Prefixes(), false)
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n comment %q;\n", tableName, tableOwner)
	fmt.Fprintf(&b, `
chain classify {
	type filter hook prerouting priority mangle; policy accept;
	iifname %q meta mark set meta mark | %#x ct mark set ct mark | %#x
	iifname != %q ct mark & %#x != 0 meta mark set meta mark | %#x
}
chain input {
	type filter hook input priority filter; policy accept;
	iifname %q drop
}
chain forward {
	type filter hook forward priority filter; policy accept;
	iifname %q jump ingress
	oifname %q ct mark & %#x != 0 ct state { established, related } jump replies
	oifname %q drop
`, deviceName, underlay.SocketMark|returnMark, returnMark, deviceName, returnMark, returnMark,
		deviceName, deviceName, deviceName, returnMark, deviceName)
	if v4WasOff {
		b.WriteString("\tmeta nfproto ipv4 drop\n")
	}
	if v6WasOff {
		b.WriteString("\tmeta nfproto ipv6 drop\n")
	}
	fmt.Fprintf(&b, `
}
chain nat {
	type nat hook postrouting priority srcnat; policy accept;
	iifname %q masquerade
}
chain ingress {
	fib daddr . mark type != unicast drop
	ip saddr != { %s } drop
	ip6 saddr != %s drop
`, deviceName, strings.Join(v4, ", "), v6)
	pools := [2][]string{v4, {v6.String()}}
	writeRestrictions(&b, false, routes, protected, pools)
	writeACL(&b, false, acl)
	b.WriteString("}\nchain replies {\n")
	writeRestrictions(&b, true, routes, protected, pools)
	writeACL(&b, true, acl)
	b.WriteString("}\n}\n")
	return b.String()
}

func writeRestrictions(b *strings.Builder, reply bool, routes []netip.Prefix, protected netip.Addr, pools [2][]string) {
	fields := []string{"ip daddr", "ip6 daddr"}
	if reply {
		fields = []string{"ct original ip daddr", "ct original ip6 daddr"}
	}
	for i, family := range []string{"ipv4", "ipv6"} {
		blocked := []string{"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3"}
		if i == 1 {
			blocked = []string{"::", "::1", "::ffff:0:0/96", "fe80::/10", "ff00::/8"}
		}
		blocked = append(blocked, pools[i]...)
		if protected.IsValid() && protected.Is6() == (i == 1) {
			blocked = append(blocked, protected.String())
		}
		fmt.Fprintf(b, "\tmeta nfproto %s %s { %s } drop\n", family, fields[i], strings.Join(blocked, ", "))
		destinations := matchingPrefixes(routes, i == 1)
		switch {
		case len(destinations) == 0:
			fmt.Fprintf(b, "\tmeta nfproto %s drop\n", family)
		case !hasDefault(destinations):
			fmt.Fprintf(b, "\tmeta nfproto %s %s != { %s } drop\n", family, fields[i], strings.Join(destinations, ", "))
		}
	}
}

func writeACL(b *strings.Builder, reply bool, acl []types.FilterRule) {
	if len(acl) == 0 {
		b.WriteString("\taccept\n")
		return
	}
	for _, rule := range acl {
		for i, family := range []string{"ip", "ip6"} {
			src, dst := matchingPrefixes(rule.SrcPrefixes, i == 1), matchingPrefixes(rule.DstPrefixes, i == 1)
			if len(src) == 0 || len(dst) == 0 {
				continue
			}
			base := "meta nfproto ipv4"
			if i == 1 {
				base = "meta nfproto ipv6"
			}
			addrField, protoField := family, "meta l4proto"
			if reply {
				addrField, protoField = "ct original "+family, "ct protocol"
			}
			if !hasDefault(src) {
				base += " " + addrField + " saddr { " + strings.Join(src, ", ") + " }"
			}
			if !hasDefault(dst) {
				base += " " + addrField + " daddr { " + strings.Join(dst, ", ") + " }"
			}
			action := "drop"
			if rule.Action == types.FilterAccept {
				action = "accept"
			}
			ports := rule.DstPortStart != 0 || (rule.DstPortEnd != 0 && rule.DstPortEnd != 65535)
			if ports && rule.IPProto == pktutil.ProtoGRE {
				continue
			}
			protos := []uint8{rule.IPProto}
			if rule.IPProto == 0 && ports {
				fmt.Fprintf(b, "\t%s %s != { tcp, udp, gre } %s\n", base, protoField, action)
				protos = []uint8{pktutil.ProtoTCP, pktutil.ProtoUDP}
			}
			for _, proto := range protos {
				match := base
				if proto != 0 {
					match += fmt.Sprintf(" %s %d", protoField, proto)
				}
				if ports && (proto == pktutil.ProtoTCP || proto == pktutil.ProtoUDP) {
					portField := "tcp dport"
					if proto == pktutil.ProtoUDP {
						portField = "udp dport"
					}
					if reply {
						portField = "ct original proto-dst"
					}
					match += fmt.Sprintf(" %s %d", portField, rule.DstPortStart)
					if rule.DstPortEnd > rule.DstPortStart {
						match += fmt.Sprintf("-%d", rule.DstPortEnd)
					}
				}
				fmt.Fprintf(b, "\t%s %s\n", match, action)
			}
		}
	}
	b.WriteString("\tdrop\n")
}

func matchingPrefixes(prefixes []netip.Prefix, ipv6 bool) []string {
	var out []string
	for _, p := range prefixes {
		if p.IsValid() && p.Addr().Is6() == ipv6 && !p.Addr().Is4In6() {
			out = append(out, p.Masked().String())
		}
	}
	return out
}

func hasDefault(prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasSuffix(p, "/0") {
			return true
		}
	}
	return false
}
