package engine

import (
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

const idlePeerAfter = time.Minute
const idleCandidateInterval = 5 * time.Minute
const deepIdleAfter = 15 * time.Minute

// Caller holds pr.mu; account for payload that the activity ticker has not
// sampled yet.
func (pr *peerRuntime) idleForProbesLocked(now time.Time) bool {
	return now.Sub(pr.lastTrafficAt) >= idlePeerAfter &&
		pr.probeTrafficBytes == pr.txBytes.Load()+pr.rxBytes.Load()
}

// Observe only payload byte counters. Probe replies and control messages must
// not keep a quiet peer in the active probing regime.
func (pr *peerRuntime) probeActivityLocked(now time.Time) (active, woke bool) {
	total := pr.txBytes.Load() + pr.rxBytes.Load()
	wasIdle := now.Sub(pr.lastTrafficAt) >= idlePeerAfter
	if total != pr.probeTrafficBytes {
		pr.probeTrafficBytes = total
		pr.lastTrafficAt = now
		return true, wasIdle
	}
	return !wasIdle, false
}

// Returns whether additional load and degraded-path checks are appropriate.
func (e *Engine) probeMaintenancePeer(peer types.PublicKey, now time.Time) bool {
	pr := e.getPeerRuntime(peer)
	if pr == nil {
		return false
	}
	q, direct := e.directPathQuality(pr, peer)
	protected := e.keepPeerAwake(pr, now)
	pr.mu.Lock()
	if pr.idleSince.IsZero() {
		pr.idleSince = now
	}
	active, woke := pr.probeActivityLocked(now)
	if !protected && now.Sub(pr.idleSince) >= deepIdleAfter && now.Sub(pr.lastTrafficAt) >= deepIdleAfter &&
		!e.selector.AwaitingIdleConfirmation(peer, pr.lastMaintenancePath) {
		pr.sleeping.Store(true)
		pr.mu.Unlock()
		return false
	}
	if pr.sleeping.Swap(false) {
		woke = true
	}
	previous := pr.lastMaintenancePath
	if !direct && !active && pr.lastTrafficAt.Before(pr.lastIdleDirectProbe) &&
		previous.Addr != "" && e.selector.HasIdleProof(peer, previous) {
		// The live route is already unavailable for forwarding. Confirm it on
		// the same endpoint before withdrawing the last advertised edge.
		pr.mu.Unlock()
		e.probePeerCandidates(peer, []types.Endpoint{previous}, true)
		return false
	}
	pr.lastMaintenancePath = q.Endpoint
	lost := previous.Addr != "" && previous != q.Endpoint && !e.selector.HasVerifiedEndpoint(peer, previous)
	if direct && pr.lastCandidateScan.IsZero() {
		// Even a jittery first direct path deserves a quiet keepalive period.
		pr.lastCandidateScan = now
	}
	scanDue := now.Sub(pr.lastCandidateScan) >= idleCandidateInterval
	scan := active || lost || (scanDue && (!direct || !q.HealthyForIdleProbe()))
	// 15s ticker: tolerate scheduler jitter around the second tick. Keep
	// probing the selected direct path inside its 45s lifetime, even on WAN jitter.
	keepalive := 25 * time.Second
	if direct && q.Endpoint.Proto == types.ProtoUDP && !q.Endpoint.IsLAN &&
		(natMappingBehindRouter(pr.meta.NAT) || natMappingBehindRouter(e.natDetector.Report())) {
		keepalive = 12 * time.Second // every maintenance tick, inside 30s UDP NAT lifetimes
	}
	primaryDue := direct && now.Sub(pr.lastIdleDirectProbe) >= keepalive
	if scan {
		pr.lastCandidateScan = now
	}
	if direct && (primaryDue || scan) {
		pr.lastIdleDirectProbe = now
	}
	pr.mu.Unlock()

	if lost {
		e.selector.ResetCandidateRetries(peer)
	} else if woke {
		e.wakeMeshRTT()
		e.selector.WakeCandidateProbes(peer, now)
	}
	if scan {
		e.probePeerCandidates(peer, e.selector.AllCandidates(peer), true)
	} else if primaryDue {
		e.probePeerCandidates(peer, []types.Endpoint{q.Endpoint}, true)
	}
	return active
}

func natMappingBehindRouter(r types.NATReport) bool {
	return r.Mapping != "" && r.Mapping != types.NATMappingPublic && r.Mapping != types.NATMappingNoReply
}

func (e *Engine) keepPeerAwake(pr *peerRuntime, now time.Time) bool {
	e.mu.RLock()
	exit := e.exitNodePeer == pr
	e.mu.RUnlock()
	if exit || now.Sub(time.Unix(0, pr.lastTransitNano.Load())) < deepIdleAfter {
		return true
	}
	if routes := e.peerRoutes.Load(); routes != nil {
		for dst, chain := range *routes {
			if dst == pr.nodeKey && len(chain) > 0 {
				return true
			}
			for _, hop := range chain {
				if hop.Target == pr.nodeKey {
					return true
				}
			}
		}
	}
	return false
}

func (e *Engine) wakeSleepingPeer(pr *peerRuntime) bool {
	if !pr.sleeping.Load() {
		return false
	}
	now := time.Now()
	pr.mu.Lock()
	if !pr.sleeping.Swap(false) {
		pr.mu.Unlock()
		return false
	}
	pr.lastTrafficAt = now
	pr.mu.Unlock()
	e.selector.WakeCandidateProbes(pr.nodeKey, now)
	e.wakeMeshRTT()
	e.triggerCoordinatedHolePunch(pr)
	return true
}

func (e *Engine) recordMeshPayloadHop(peer types.PublicKey, inner []byte) {
	if kind, _, _, err := protocol.ParseHeader(inner); err == nil && kind == protocol.PacketData {
		if pr := e.getPeerRuntime(peer); pr != nil {
			pr.lastTransitNano.Store(time.Now().UnixNano())
			e.wakeSleepingPeer(pr)
		}
	}
}

func (e *Engine) recordPeerSendFailure(peer types.PublicKey, ep types.Endpoint) {
	if e.selector.RecordSendFailure(peer, ep) {
		e.probeAfterPathLoss(peer)
	}
}

func (e *Engine) probeAfterPathLoss(peer types.PublicKey) {
	if pr := e.getPeerRuntime(peer); pr != nil {
		pr.mu.Lock()
		pr.lastMaintenancePath = types.Endpoint{}
		pr.lastCandidateScan = time.Now()
		pr.lastIdleDirectProbe = time.Time{}
		pr.mu.Unlock()
		e.probePeerCandidates(peer, e.selector.AllCandidates(peer), true)
	}
}

func (e *Engine) recoverRelayPeers() {
	if !e.isRunning() {
		return
	}
	e.mu.RLock()
	var peers []*peerRuntime
	for _, pr := range e.peersByKey {
		pr.mu.RLock()
		online := pr.meta.Online
		pr.mu.RUnlock()
		if online {
			peers = append(peers, pr)
		}
	}
	e.mu.RUnlock()
	for _, pr := range peers {
		k := pr.nodeKey
		if e.peerDirectOnly(k) || !e.pinnedPeerRelay(k).IsZero() {
			continue
		}
		last := pr.autoPath.Load()
		if last == nil || last.mode != pathDecisionCenterRelay {
			if mode, _, _, _ := e.peekPathDecision(pr, k); mode != pathDecisionNone {
				continue
			}
		}
		e.selector.ResetCandidateRetries(k)
		e.probeAfterPathLoss(k)
	}
}
