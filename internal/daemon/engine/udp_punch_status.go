package engine

import (
	"net/netip"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/nat"
	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/pkg/types"
)

type udpPunchFamilies uint8

const (
	udpPunchIPv4 udpPunchFamilies = 1 << iota
	udpPunchIPv6
)

// udpPunchAttempt tracks coordinated probes for NAT mappings and IPv6 firewall pinholes.
// Its families are immutable; probe IDs and results are guarded by the peer mutex.
type udpPunchAttempt struct {
	started  time.Time
	families udpPunchFamilies
	probes   map[uint64]struct{}
	verified types.Endpoint
}

func publicUDPPunchFamily(ep types.Endpoint) udpPunchFamilies {
	if ep.Proto != types.ProtoUDP || ep.IsLAN {
		return 0
	}
	endpoint, err := netip.ParseAddrPort(ep.Addr)
	if err != nil || !isPublicRoutableIP(endpoint.Addr()) {
		return 0
	}
	if endpoint.Addr().Unmap().Is4() {
		return udpPunchIPv4
	}
	return udpPunchIPv6
}

func (a *udpPunchAttempt) matches(ep types.Endpoint) bool {
	return a.families&publicUDPPunchFamily(ep) != 0
}

func (e *Engine) beginUDPPunch(pr *peerRuntime, peerKind nat.Kind, cands []types.Endpoint) *udpPunchAttempt {
	var families udpPunchFamilies
	kind, _, mapped, _ := e.natDetector.Snapshot()
	if kind != nat.KindPublic {
		// A single translated STUN observation is enough to identify the
		// mapped family, even before the detector classifies the NAT.
		families = publicUDPPunchFamily(types.Endpoint{Proto: types.ProtoUDP, Addr: mapped})
	}
	if peerKind == nat.KindCone || peerKind == nat.KindSymmetric {
		// The signaling peer advertises its STUN endpoint before local addresses.
		for _, ep := range cands {
			if family := publicUDPPunchFamily(ep); family != 0 {
				families |= family
				break
			}
		}
	}
	// A native public IPv6 address can be behind stateful ingress filtering
	// without any NAT or STUN mapping. Only a matching coordinated Pong can
	// verify this attempt; an ordinary direct connection is never relabeled.
	if _, v6 := e.hub.ListenerFamilies(types.ProtoUDP); v6 {
		for _, ep := range cands {
			if publicUDPPunchFamily(ep) == udpPunchIPv6 {
				families |= udpPunchIPv6
				break
			}
		}
	}
	if families == 0 {
		return nil
	}
	if _, verified := e.selector.BestQualityForProto(pr.nodeKey, types.ProtoUDP); verified {
		return nil
	}

	pr.mu.Lock()
	defer pr.mu.Unlock()
	now := time.Now()
	a := pr.udpPunch
	// Repeated bursts belong to the same attempt while UDP is still unverified,
	// so regular retries do not keep pushing back the timeout label.
	if a != nil && a.families == families &&
		a.verified.Addr == "" && len(a.probes) != 0 && now.Sub(a.started) <= transport.PathActiveTTL {
		return a
	}
	attempt := &udpPunchAttempt{
		started:  now,
		families: families,
		probes:   make(map[uint64]struct{}),
	}
	pr.udpPunch = attempt
	return attempt
}

func (pr *peerRuntime) trackUDPPunchProbe(attempt *udpPunchAttempt, id uint64, pending bool) {
	pr.mu.Lock()
	defer pr.mu.Unlock()
	if pr.udpPunch != attempt || attempt.verified.Addr != "" {
		return
	}
	if pending {
		attempt.probes[id] = struct{}{}
	} else {
		delete(attempt.probes, id)
	}
}

func (pr *peerRuntime) activeUDPPunchFor(ep types.Endpoint, now time.Time) *udpPunchAttempt {
	if ep.Proto != types.ProtoUDP {
		return nil
	}
	pr.mu.RLock()
	defer pr.mu.RUnlock()
	attempt := pr.udpPunch
	if attempt == nil || attempt.verified.Addr != "" || !attempt.matches(ep) || now.Sub(attempt.started) > transport.PathActiveTTL {
		return nil
	}
	return attempt
}

// Call after a Pong establishes the first verified UDP path for the peer.
func (pr *peerRuntime) recordUDPPunchReplyLocked(id uint64, ep types.Endpoint) {
	attempt := pr.udpPunch
	if attempt == nil {
		return
	}
	if _, ok := attempt.probes[id]; ok && attempt.matches(ep) {
		attempt.verified = ep
		attempt.probes = nil
	} else {
		// An ordinary UDP probe established the path.
		pr.udpPunch = nil
	}
}

func (e *Engine) udpPunchStatus(pr *peerRuntime, now time.Time, activeUDPAddr string) string {
	pr.mu.RLock()
	attempt := pr.udpPunch
	if attempt == nil || len(attempt.probes) == 0 && attempt.verified.Addr == "" {
		pr.mu.RUnlock()
		return ""
	}
	started, verified := attempt.started, attempt.verified
	pr.mu.RUnlock()

	if verified.Addr != "" {
		if activeUDPAddr == verified.Addr && e.selector.HasVerifiedEndpoint(pr.nodeKey, verified) {
			return "verified"
		}
		return ""
	}
	if now.Sub(started) > transport.PathActiveTTL {
		return ""
	}
	// Ordinary probing may verify UDP independently. Never call that a
	// failed punch or claim that the coordinated attempt established it.
	if _, ok := e.selector.BestQualityForProto(pr.nodeKey, types.ProtoUDP); ok {
		return ""
	}
	if now.Sub(started) > peerProbeReplyTTL {
		return "unconfirmed"
	}
	return "probing"
}
