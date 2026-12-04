package filter

import (
	"net/netip"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/pkg/types"
)

type overlayEcho struct {
	selfV4 netip.Addr
	selfV6 netip.Addr
	peers  map[netip.Addr]struct{}
}

func (e overlayEcho) matches(pkt pktutil.ParsedPacket, inbound bool) bool {
	if !(pkt.IsEchoRequest() || pkt.IsEchoReply()) {
		return false
	}
	local, remote := pkt.SrcIP, pkt.DstIP
	if inbound {
		local, remote = remote, local
	}
	if local != e.selfV4 && local != e.selfV6 {
		return false
	}
	_, ok := e.peers[remote]
	return ok
}

func allowsOverlayEcho(rules []types.FilterRule, pkt pktutil.ParsedPacket) bool {
	i := FirstMatch(rules, pkt)
	if i < 0 {
		return true
	}
	rule := rules[i]
	// Policy compilation appends this sentinel after all authored rules.
	// A matching explicit drop (including an explicit catch-all) still wins.
	return rule.Action == types.FilterAccept || i == len(rules)-1 && isDefaultDrop(rule)
}

func isDefaultDrop(rule types.FilterRule) bool {
	return rule.Action == types.FilterDrop && rule.IPProto == 0 && rule.DstPortStart == 0 && rule.DstPortEnd == 0 &&
		matchesAllIPs(rule.SrcPrefixes) && matchesAllIPs(rule.DstPrefixes)
}

func matchesAllIPs(prefixes []netip.Prefix) bool {
	return len(prefixes) == 2 &&
		prefixes[0] == netip.PrefixFrom(netip.IPv4Unspecified(), 0) &&
		prefixes[1] == netip.PrefixFrom(netip.IPv6Unspecified(), 0)
}
