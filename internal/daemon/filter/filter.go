package filter

import (
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/flowtrack"
	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/pkg/types"
)

type flowKey struct {
	inbound bool
	proto   uint8
	srcIP   netip.Addr
	srcPort uint16
	dstIP   netip.Addr
	dstPort uint16
}

// Engine enforces compiled NetMap ACL FilterRules with stateful return-traffic connection tracking
// and immediate conntrack re-validation whenever policies change.
type Engine struct {
	mu    sync.RWMutex
	rules []types.FilterRule
	flows flowtrack.Table[flowKey, pktutil.ParsedPacket]
	echo  overlayEcho

	droppedIn  atomic.Uint64
	droppedOut atomic.Uint64
}

func New() *Engine {
	return new(Engine)
}

// SetRules atomically replaces active FilterRules and immediately purges any established conntrack
// entries whose originating packet is no longer authorized by the updated policy!
func (f *Engine) SetRules(rules []types.FilterRule) {
	f.setRules(rules, overlayEcho{})
}

// SetNodeRules also enables the default Echo rule for the current node and
// the exact member addresses in its authorized map.
func (f *Engine) SetNodeRules(rules []types.FilterRule, self types.PeerNode, peers []types.PeerNode) {
	echo := overlayEcho{selfV4: self.IPv4, selfV6: self.IPv6, peers: make(map[netip.Addr]struct{}, len(peers))}
	for _, peer := range peers {
		if peer.IPv4.IsValid() {
			echo.peers[peer.IPv4] = struct{}{}
		}
		if peer.IPv6.IsValid() {
			echo.peers[peer.IPv6] = struct{}{}
		}
	}
	f.setRules(rules, echo)
}

func (f *Engine) setRules(rules []types.FilterRule, echo overlayEcho) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.echo = echo
	if reflect.DeepEqual(f.rules, rules) {
		return
	}
	cp := make([]types.FilterRule, len(rules))
	copy(cp, rules)
	f.rules = cp
	if len(cp) == 0 {
		f.flows.Reset()
		return
	}
	f.flows.Retain(time.Now(), func(_ flowKey, original pktutil.ParsedPacket) bool {
		return evalRules(cp, original)
	})
}

// Reset flushes all rules and connection-tracking state (e.g. on `acktierd down`).
func (f *Engine) Reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rules = nil
	f.echo = overlayEcho{}
	f.flows.Reset()
}

// AllowsTuple checks whether a 5-tuple originating packet is permitted under current ACL rules
// (used to evict revoked Gateway NAT sessions upon live ACL updates).
func (f *Engine) AllowsTuple(srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16, proto uint8) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if len(f.rules) == 0 {
		return true
	}
	v := uint8(4)
	if srcIP.Is6() || dstIP.Is6() {
		v = 6
	}
	return evalRules(f.rules, pktutil.ParsedPacket{
		Version: v,
		Proto:   proto,
		SrcIP:   srcIP,
		DstIP:   dstIP,
		SrcPort: srcPort,
		DstPort: dstPort,
	})
}

var (
	cgnatPrefix4   = netip.MustParsePrefix("100.64.0.0/10")
	publicSamples4 = []netip.Addr{
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("198.51.100.1"),
	}
	publicSamples6 = []netip.Addr{
		netip.MustParseAddr("2606:4700:4700::1111"),
		netip.MustParseAddr("2001:4860:4860::8888"),
	}
)

// AllowsExitAccess reports whether the active ACL rules permit self to send
// public Internet traffic via exit's approved default routes and whether exit
// DNS (UDP port 53 to exit) is permitted.
func (f *Engine) AllowsExitAccess(self, exit types.PeerNode) (exitApproved, internetAllowed, dnsAllowed bool) {
	var exitV4, exitV6 bool
	for _, r := range exit.ApprovedRoutes {
		if r.Bits() == 0 {
			if r.Addr().Is4() {
				exitV4 = true
			} else if r.Addr().Is6() {
				exitV6 = true
			}
		}
	}
	if !exitV4 && !exitV6 {
		return false, false, false
	}
	f.mu.RLock()
	rules := f.rules
	f.mu.RUnlock()
	if len(rules) == 0 {
		return true, true, true
	}

	dnsAllowed = (self.IPv4.IsValid() && exit.IPv4.IsValid() &&
		evalRules(rules, pktutil.ParsedPacket{Version: 4, Proto: pktutil.ProtoUDP, SrcIP: self.IPv4, DstIP: exit.IPv4, DstPort: 53})) ||
		(self.IPv6.IsValid() && exit.IPv6.IsValid() &&
			evalRules(rules, pktutil.ParsedPacket{Version: 6, Proto: pktutil.ProtoUDP, SrcIP: self.IPv6, DstIP: exit.IPv6, DstPort: 53}))

	for _, r := range rules {
		if r.Action != types.FilterAccept {
			continue
		}
		v4Src := exitV4 && self.IPv4.IsValid() && prefixSliceContains(r.SrcPrefixes, self.IPv4)
		v6Src := exitV6 && self.IPv6.IsValid() && prefixSliceContains(r.SrcPrefixes, self.IPv6)
		if !v4Src && !v6Src {
			continue
		}
		protos := []uint8{r.IPProto}
		if r.IPProto == 0 {
			protos = []uint8{pktutil.ProtoTCP, pktutil.ProtoUDP}
		}
		port := r.DstPortStart
		if port == 0 {
			port = 443
		}
		for _, dst := range r.DstPrefixes {
			sample, version, ok := samplePublicExitIP(dst)
			if !ok {
				continue
			}
			var src netip.Addr
			if version == 4 {
				if !v4Src {
					continue
				}
				src = self.IPv4
			} else {
				if !v6Src {
					continue
				}
				src = self.IPv6
			}
			for _, proto := range protos {
				if evalRules(rules, pktutil.ParsedPacket{
					Version: version,
					Proto:   proto,
					SrcIP:   src,
					DstIP:   sample,
					DstPort: port,
				}) {
					return true, true, dnsAllowed
				}
			}
		}
	}
	return true, false, dnsAllowed
}

func samplePublicExitIP(p netip.Prefix) (netip.Addr, uint8, bool) {
	if !p.IsValid() {
		return netip.Addr{}, 0, false
	}
	masked := p.Masked()
	if masked.Addr().Is4() {
		for _, s := range publicSamples4 {
			if masked.Contains(s) {
				return s, 4, true
			}
		}
		if addr := masked.Addr(); isPublicInternetIP(addr) {
			return addr, 4, true
		}
		if next := masked.Addr().Next(); masked.Contains(next) && isPublicInternetIP(next) {
			return next, 4, true
		}
		return netip.Addr{}, 0, false
	}
	for _, s := range publicSamples6 {
		if masked.Contains(s) {
			return s, 6, true
		}
	}
	if addr := masked.Addr(); isPublicInternetIP(addr) {
		return addr, 6, true
	}
	if next := masked.Addr().Next(); masked.Contains(next) && isPublicInternetIP(next) {
		return next, 6, true
	}
	return netip.Addr{}, 0, false
}

func isPublicInternetIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsValid() &&
		!ip.IsPrivate() &&
		!ip.IsLoopback() &&
		!ip.IsLinkLocalUnicast() &&
		!ip.IsLinkLocalMulticast() &&
		!ip.IsMulticast() &&
		!ip.IsUnspecified() &&
		!(ip.Is4() && cgnatPrefix4.Contains(ip))
}

func (f *Engine) Stats() (activeRules int, droppedInbound, droppedOutbound uint64) {
	f.mu.RLock()
	activeRules = len(f.rules)
	f.mu.RUnlock()
	return activeRules, f.droppedIn.Load(), f.droppedOut.Load()
}

// AllowOutbound checks whether an outbound L3 packet is well-formed, uses a supported L4 protocol,
// is permitted by ACLs, and records reverse conntrack state.
func (f *Engine) AllowOutbound(raw []byte) bool {
	_, ok := f.ParseAllowedOutbound(raw)
	return ok
}

// ParseAllowedOutbound evaluates outbound ACLs and returns the parsed packet
// so routing can reuse the same validated header.
func (f *Engine) ParseAllowedOutbound(raw []byte) (pktutil.ParsedPacket, bool) {
	// Parse even without ACLs so unsupported or fragmented packets still fail closed.
	pkt, err := pktutil.Parse(raw)
	if err != nil || !f.allowParsedPacket(pkt, false) {
		f.droppedOut.Add(1)
		return pktutil.ParsedPacket{}, false
	}
	return pkt, true
}

// AllowOutboundParsed rechecks a previously parsed packet after delayed delivery.
func (f *Engine) AllowOutboundParsed(pkt pktutil.ParsedPacket) bool {
	if f.allowParsedPacket(pkt, false) {
		return true
	}
	f.droppedOut.Add(1)
	return false
}

// AllowInbound checks whether an inbound decrypted L3 packet is well-formed, uses a supported L4 protocol,
// and matches an established conntrack flow or an explicit accept ACL rule.
func (f *Engine) AllowInbound(raw []byte) bool {
	pkt, err := pktutil.Parse(raw)
	if err != nil {
		f.droppedIn.Add(1)
		return false
	}
	return f.AllowInboundParsed(pkt)
}

// AllowInboundParsed evaluates inbound ACLs and conntrack on an already-parsed L3 packet.
func (f *Engine) AllowInboundParsed(pkt pktutil.ParsedPacket) bool {
	if f.allowParsedPacket(pkt, true) {
		return true
	}
	f.droppedIn.Add(1)
	return false
}

func (f *Engine) allowParsedPacket(pkt pktutil.ParsedPacket, inbound bool) bool {
	now := time.Now()

	// Shared read-lock fast path for active flows and empty rule sets; SetRules holds f.mu.Lock().
	f.mu.RLock()
	if len(f.rules) == 0 {
		f.mu.RUnlock()
		return true
	}
	if f.echo.matches(pkt, inbound) {
		allowed := allowsOverlayEcho(f.rules, pkt)
		f.mu.RUnlock()
		return allowed
	}
	if matched, needsWrite := f.matchConntrackFastRLocked(pkt, inbound, now); matched && !needsWrite {
		f.mu.RUnlock()
		return true
	} else if !matched && !needsWrite {
		// A reverse entry records the original, accepted tuple. SetRules
		// revalidates it under the exclusive lock before publishing new rules.
		revKey, hasRev := buildReverseKey(pkt)
		if !hasRev {
			allowed := evalRules(f.rules, pkt)
			f.mu.RUnlock()
			return allowed
		}
		revKey.inbound = !inbound
		if revMatched, revNeedsWrite := f.flows.MatchFast(revKey, now, true); revMatched && !revNeedsWrite {
			f.mu.RUnlock()
			return true
		} else if !revMatched && !evalRules(f.rules, pkt) {
			f.mu.RUnlock()
			return false
		}
	}
	f.mu.RUnlock()

	// Authorization and conntrack mutation are one write-locked transaction: packets evaluated
	// before SetRules cannot repopulate entries after it has purged them.
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.rules) == 0 {
		return true
	}

	if f.matchConntrackLocked(pkt, inbound) {
		return true
	}
	if rev, ok := buildReverseKey(pkt); ok {
		rev.inbound = !inbound
		if f.flows.Match(rev, time.Now(), true) {
			return true
		}
	}
	if evalRules(f.rules, pkt) {
		f.recordReverseConntrackLocked(pkt, !inbound)
		return true
	}
	return false
}

func (f *Engine) matchConntrackFastRLocked(pkt pktutil.ParsedPacket, inbound bool, now time.Time) (matched, needsWrite bool) {
	if _, isQuote := pkt.ICMPErrorQuote(); isQuote {
		return false, true
	}
	key, ok := buildLookupKey(pkt)
	if !ok {
		return false, false
	}
	key.inbound = inbound
	return f.flows.MatchFast(key, now, true)
}

func (f *Engine) matchConntrackLocked(pkt pktutil.ParsedPacket, inbound bool) bool {
	now := time.Now()
	if original, ok := pkt.ICMPErrorQuote(); ok {
		if key, ok := buildReverseKey(original); ok {
			key.inbound = inbound
			if f.flows.Match(key, now, false) {
				return true
			}
		}
		// An error can also quote a packet on the tracked return path.
		key, ok := buildLookupKey(original)
		key.inbound = !inbound
		return ok && f.flows.Match(key, now, false)
	}
	key, ok := buildLookupKey(pkt)
	if !ok {
		return false
	}
	key.inbound = inbound
	return f.flows.Match(key, now, true)
}

func (f *Engine) recordReverseConntrackLocked(pkt pktutil.ParsedPacket, inbound bool) {
	revKey, ok := buildReverseKey(pkt)
	if !ok {
		return
	}
	revKey.inbound = inbound
	origMeta := pkt
	origMeta.Payload = nil // Do not retain packet payload buffer in conntrack!
	f.flows.Record(revKey, origMeta, time.Now(), flowtrack.IdleTimeout(pkt.Proto))
}

func buildReverseKey(pkt pktutil.ParsedPacket) (flowKey, bool) {
	switch pkt.Proto {
	case pktutil.ProtoTCP, pktutil.ProtoUDP, pktutil.ProtoGRE:
		return flowKey{
			proto:   pkt.Proto,
			srcIP:   pkt.DstIP,
			srcPort: pkt.DstPort,
			dstIP:   pkt.SrcIP,
			dstPort: pkt.SrcPort,
		}, true
	case pktutil.ProtoICMPv4, pktutil.ProtoICMPv6:
		if pkt.IsEchoRequest() {
			return flowKey{proto: pkt.Proto, srcIP: pkt.DstIP, srcPort: pkt.ICMPID, dstIP: pkt.SrcIP, dstPort: pkt.ICMPSeq}, true
		}
	}
	return flowKey{}, false
}

func buildLookupKey(pkt pktutil.ParsedPacket) (flowKey, bool) {
	switch pkt.Proto {
	case pktutil.ProtoTCP, pktutil.ProtoUDP, pktutil.ProtoGRE:
		return flowKey{
			proto:   pkt.Proto,
			srcIP:   pkt.SrcIP,
			srcPort: pkt.SrcPort,
			dstIP:   pkt.DstIP,
			dstPort: pkt.DstPort,
		}, true
	case pktutil.ProtoICMPv4, pktutil.ProtoICMPv6:
		if pkt.IsEchoReply() {
			return flowKey{proto: pkt.Proto, srcIP: pkt.SrcIP, srcPort: pkt.ICMPID, dstIP: pkt.DstIP, dstPort: pkt.ICMPSeq}, true
		}
	}
	return flowKey{}, false
}

func evalRules(rules []types.FilterRule, pkt pktutil.ParsedPacket) bool {
	i := FirstMatch(rules, pkt)
	return i >= 0 && rules[i].Action == types.FilterAccept
}

// FirstMatch returns the zero-based matching rule for a new packet, or -1.
// Authorization and the console's stateless preview use the same matcher.
func FirstMatch(rules []types.FilterRule, pkt pktutil.ParsedPacket) int {
	for i, r := range rules {
		if r.IPProto != 0 && r.IPProto != pkt.Proto {
			continue
		}
		if !prefixSliceContains(r.SrcPrefixes, pkt.SrcIP) || !prefixSliceContains(r.DstPrefixes, pkt.DstIP) {
			continue
		}
		if pkt.Proto == pktutil.ProtoGRE && (r.DstPortStart != 0 || (r.DstPortEnd != 0 && r.DstPortEnd != 65535)) {
			continue
		}
		if (pkt.Proto == pktutil.ProtoTCP || pkt.Proto == pktutil.ProtoUDP) && (r.DstPortStart != 0 || r.DstPortEnd != 0) {
			if pkt.DstPort < r.DstPortStart || pkt.DstPort > r.DstPortEnd {
				continue
			}
		}
		return i
	}
	return -1
}

func prefixSliceContains(pfxs []netip.Prefix, ip netip.Addr) bool {
	for _, p := range pfxs {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
