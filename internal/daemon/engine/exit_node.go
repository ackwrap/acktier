package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/pkg/types"
)

// SetExitNode dynamically switches or clears ("none" / "") the client's active global Exit Node.
func (e *Engine) SetExitNode(target string) error {
	return e.SetExitNodeOptions(target, nil)
}

func (e *Engine) SetExitNodeOptions(target string, allowLAN *bool) error {
	return e.SetExitNodeWithBypass(target, allowLAN, nil)
}

// SetExitNodeWithBypass changes the local exit and its direct-routing exceptions.
// A nil list keeps the saved exceptions; an empty list clears them.
func (e *Engine) SetExitNodeWithBypass(target string, allowLAN *bool, bypass []string) error {
	return e.SetExitNodeWithOptions(target, allowLAN, nil, bypass)
}

// SetExitNodeWithOptions changes the local exit, LAN bypass, strict direct-bypass
// blocking firewall, and explicit direct-routing exceptions live without restart.
func (e *Engine) SetExitNodeWithOptions(target string, allowLAN, blockDirectBypass *bool, bypass []string) error {
	return e.SetExitNodeConfig(target, allowLAN, blockDirectBypass, nil, bypass)
}

var ErrExitChanged = errors.New("global exit node changed or was cleared")

var ErrSelfExitNodeConflict = errors.New("this device is approved as an exit node and cannot use another global exit node")

func hasDefaultRoute(routes []netip.Prefix) bool {
	for _, rt := range routes {
		if rt.IsValid() && rt.Bits() == 0 {
			return true
		}
	}
	return false
}

func (e *Engine) isSelfExitNode() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return hasDefaultRoute(e.selfApprovedRoutes)
}

// SetExitProtection compares the exit shown in status and changes only the two
// guards. Keep the comparison under the same lock as CLI and control updates.
func (e *Engine) SetExitProtection(expected string, block, noFallback bool) error {
	return e.ApplyExitNodeOptions(ExitNodeOptions{
		KeepTarget:              true,
		ExpectedExitNode:        &expected,
		RequireActiveSystemExit: true,
		BlockDirectBypass:       &block,
		ExitNoFallback:          &noFallback,
	})
}

// SetExitNodeConfig changes exit node, LAN bypass, direct-bypass firewall,
// fail-closed no-fallback kill-switch, and explicit bypass CIDRs live.
// Clearing the exit node ("") automatically disables ExitNoFallback so direct
// broadband access is restored cleanly.
func (e *Engine) SetExitNodeConfig(target string, allowLAN, blockDirectBypass, exitNoFallback *bool, bypass []string) error {
	return e.ApplyExitNodeOptions(ExitNodeOptions{
		Target:            target,
		AllowLAN:          allowLAN,
		BlockDirectBypass: blockDirectBypass,
		ExitNoFallback:    exitNoFallback,
		Bypass:            bypass,
	})
}

func parseExitBypass(values []string) ([]netip.Prefix, error) {
	var prefixes []netip.Prefix
	seen := make(map[netip.Prefix]bool, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			if addr, addrErr := netip.ParseAddr(value); addrErr == nil && addr.Zone() == "" {
				addr = addr.Unmap()
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			}
		}
		if prefix.Bits() <= 0 || prefix.Addr().Is4In6() || types.IsSpecialNonRoutableAddr(prefix.Masked().Addr()) {
			return nil, fmt.Errorf("invalid exit bypass IP or CIDR: %q", value)
		}
		prefix = prefix.Masked()
		if !seen[prefix] {
			seen[prefix] = true
			prefixes = append(prefixes, prefix)
		}
	}
	return prefixes, nil
}

func normalizeExitTarget(target string) string {
	target = strings.TrimSpace(target)
	if strings.EqualFold(target, "none") || strings.EqualFold(target, "off") {
		return ""
	}
	return target
}

func exitTargetKey(nm types.NetMap, target string) types.PublicKey {
	if target == "" {
		return types.PublicKey{}
	}
	for _, p := range nm.Peers {
		if p.KeyRevoked || !matchesExitTarget(p, target) {
			continue
		}
		for _, route := range p.ApprovedRoutes {
			if route.Bits() == 0 {
				return p.NodeKey
			}
		}
	}
	return types.PublicKey{}
}

func exitTargetLabel(target string, key types.PublicKey, peers []types.PeerNode) string {
	if target == "" || key.IsZero() {
		return target
	}
	label := target
	for _, peer := range peers {
		if peer.NodeKey == key {
			if strings.EqualFold(peer.Name, target) || !matchesExitTarget(peer, target) {
				label = peer.Name
			}
			break
		}
	}
	if label == "" || otherPeerMatchesExitTarget(peers, key, label) {
		return key.String()
	}
	return label
}

func otherPeerMatchesExitTarget(peers []types.PeerNode, key types.PublicKey, target string) bool {
	for _, peer := range peers {
		if peer.NodeKey != key && matchesExitTarget(peer, target) {
			return true
		}
	}
	return false
}

func matchesExitTarget(p types.PeerNode, target string) bool {
	// Node.Name is assigned by the owner/center; Hostname is self-reported.
	return strings.EqualFold(p.Name, target) || (p.IPv4.IsValid() && p.IPv4.String() == target) ||
		(p.IPv6.IsValid() && strings.EqualFold(p.IPv6.String(), target)) || strings.EqualFold(p.NodeKey.String(), target)
}

func (pr *peerRuntime) exitProbeState() (confirmed, missed bool) {
	pr.mu.RLock()
	defer pr.mu.RUnlock()
	return !pr.lastExitProbe.IsZero() && time.Since(pr.lastExitProbe) < 20*time.Second, pr.exitProbeMisses >= 3
}

func exitPathUnavailable(confirmed, missed, online, active bool) bool {
	return missed || (!confirmed && !online && !active)
}

func (e *Engine) invalidateLocalInterfaceIPs() {
	e.localHostIPs.invalidate()
}

func localAPIHostIP(addr string) netip.Addr {
	host, _, _ := net.SplitHostPort(addr)
	ip, _ := netip.ParseAddr(host)
	return ip.Unmap()
}

func (e *Engine) setActiveControlHostLocked(host string) {
	e.activeControlHost = host // Also used for DNS and underlay routing.
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		e.activeControlIP.Store(&ip)
	} else {
		e.activeControlIP.Store(nil)
	}
}

func (e *Engine) isHostManagementOrLocalIP(dstIP netip.Addr) bool {
	ip := dstIP.Unmap()
	snapshot := e.localHostIPs.load(enumerateLocalInterfaceIPs)
	if !snapshot.complete {
		return true
	}
	for _, lip := range snapshot.addrs {
		if lip == ip {
			return true
		}
	}
	if e.localAPIIP.IsValid() && e.localAPIIP == ip {
		return true
	}
	ctrlIP := e.activeControlIP.Load()
	return ctrlIP != nil && *ctrlIP == ip
}

func (e *Engine) watchExitReachability(runCtx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-runCtx.Done():
			return
		case <-ticker.C:
		}
		e.mu.RLock()
		exit := e.exitNodePeer
		e.mu.RUnlock()
		if exit == nil || !e.isRunning() {
			continue
		}
		exit.mu.RLock()
		key := exit.meta.NodeKey
		exit.mu.RUnlock()
		ctx, cancel := context.WithTimeout(runCtx, 3*time.Second)
		_, err := e.PingPeer(ctx, key.String())
		cancel()
		if runCtx.Err() != nil {
			return
		}
		exit.mu.Lock()
		if err == nil {
			exit.exitProbeMisses = 0
			exit.lastExitProbe = time.Now()
		} else {
			exit.exitProbeMisses = min(exit.exitProbeMisses+1, 3)
		}
		exit.mu.Unlock()
	}
}

func (e *Engine) isSelfApprovedDestination(dst netip.Addr) bool {
	if e.isOverlayAddr(dst) || types.IsSpecialNonRoutableAddr(dst) {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return containsApprovedRoute(e.selfApprovedRoutes, dst)
}

func containsApprovedRoute(routes []netip.Prefix, dst netip.Addr) bool {
	for _, pfx := range routes {
		if pfx.Contains(dst) {
			return true
		}
	}
	return false
}

func (e *Engine) gatewayAllowsFlow(src netip.Addr, srcPort uint16, dst netip.Addr, dstPort uint16, proto uint8) bool {
	if e.directory.userspace.Load() && proto != pktutil.ProtoTCP && proto != pktutil.ProtoUDP &&
		!e.isApprovedSubnetAddress(netip.AddrPortFrom(dst, dstPort).String()) {
		id, _, err := e.choiceForSource(src)
		if err != nil || (id != "" && id != directChoice) {
			return false
		}
	}
	e.mu.RLock()
	_, validPeer := e.peersByIP[src]
	e.mu.RUnlock()
	return validPeer && e.isRunning() && e.isSelfApprovedDestination(dst) &&
		e.pktFilter.AllowsTuple(src, srcPort, dst, dstPort, proto)
}

func (e *Engine) isAssignedPeerIP(pr *peerRuntime, ip netip.Addr) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.peersByIP[ip] == pr
}

// validateInboundPeerSource strictly separates destination routing from source-IP authorization:
//  1. Overlay IPs are valid only if they equal the peer's assigned IPv4/IPv6.
//  2. Non-overlay subnet IPs are valid ONLY if covered by a non-default, non-overlay ApprovedRoute of `pr`.
//  3. External Internet source IPs via Exit Node are valid ONLY if `pr` is our actively selected Exit Node
//     AND the packet matches an established outbound flow tracked in `e.exitFlows`!
func (e *Engine) validateInboundPeerSource(pr *peerRuntime, plainIP []byte) (pktutil.ParsedPacket, bool) {
	var zero pktutil.ParsedPacket
	if pr == nil {
		return zero, false
	}
	pkt, err := pktutil.Parse(plainIP)
	if err != nil || !pkt.SrcIP.IsValid() || !pkt.DstIP.IsValid() {
		return zero, false
	}
	srcIP := pkt.SrcIP.Unmap()
	if e.isMagicDNS(srcIP) {
		return zero, false
	}
	if types.IsSpecialNonRoutableAddr(srcIP) {
		// IPv6 routers can report PTB from a link-local address. Such a
		// packet must still pass the selected exit's flow check below.
		if _, related := pkt.ICMPErrorQuote(); !srcIP.IsLinkLocalUnicast() || !related {
			return zero, false
		}
	}

	pr.mu.RLock()
	peerKey := pr.meta.NodeKey
	peerV4 := pr.meta.IPv4
	peerV6 := pr.meta.IPv6
	subnets := pr.nonDefaultSubnets
	hasExitV4 := pr.hasExitV4
	hasExitV6 := pr.hasExitV6
	pr.mu.RUnlock()

	// Case 1: Overlay address space — ONLY the peer's exact assigned node IP is ever valid!
	if e.isOverlayAddr(srcIP) {
		if srcIP == peerV4 || srcIP == peerV6 {
			return pkt, true
		}
		return zero, false
	}

	// Case 2: Approved non-default, non-overlay subnet route owned by `pr`
	for _, pfx := range subnets {
		if pfx.Contains(srcIP) {
			return pkt, true
		}
	}

	// Case 3: External Internet return traffic from the locally SELECTED Exit Node matching an outbound flow!
	e.mu.RLock()
	isSelectedExit := e.exitNodePeer == pr
	e.mu.RUnlock()
	if isSelectedExit && ((srcIP.Is4() && hasExitV4) || (srcIP.Is6() && hasExitV6)) {
		if e.exitFlows.MatchInbound(peerKey, pkt) {
			return pkt, true
		}
	}

	return zero, false
}
