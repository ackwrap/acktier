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
	if !e.pinnedPeerRelay(peer).IsZero() {
		return false
	}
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
	if e.beginPeerWakeLocked(pr, now) {
		active, woke = true, true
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
	woke := e.beginPeerWakeLocked(pr, now)
	pr.mu.Unlock()
	if woke {
		e.selector.WakeCandidateProbes(pr.nodeKey, now)
		if wake := pr.wakePath.Load(); wake != nil {
			e.probePeerCandidates(pr.nodeKey, []types.Endpoint{wake.endpoint}, false)
		}
		e.wakeMeshRTT()
		e.triggerCoordinatedHolePunch(pr)
	}
	return woke
}

// A payload (including one queued for a handshake) can wake one automatic
// relay. Looking at routes or running a mesh RTT probe must never do this.
func (e *Engine) wakePayloadPaths(pr *peerRuntime) bool {
	woke := e.wakeSleepingPeer(pr)
	dst := pr.nodeKey
	if e.meshRouter == nil || !e.pinnedPeerRelay(dst).IsZero() || e.peerDirectOnly(dst) || e.fixedPeerTransport(pr) != "" {
		return woke
	}
	next, hint := e.meshRouter.SleepingRelay(dst)
	if rt, ok := e.meshRouter.LookupRelay(dst); ok {
		// A snapshot made just before sleep may still contain the old hop.
		if !hint {
			relay := e.getPeerRuntime(rt.NextHop)
			if relay == nil || !relay.sleeping.Load() {
				return woke
			}
			next = rt.NextHop
		} else if _, usable := e.usableMeshHopEndpoint(rt.NextHop, ""); usable {
			return woke
		}
	}
	if next.IsZero() {
		return woke
	}
	if _, live := e.directPathQuality(pr, dst); live {
		return woke
	}
	if _, pending := e.pendingWakeEndpoint(pr, ""); pending {
		return woke
	}
	if relay := e.getPeerRuntime(next); relay != nil {
		e.wakeSleepingPeer(relay)
		// Publish the pending first hop before path selection or handshake
		// dispatch, including when a concurrent sender started the wake.
		e.recomputeMeshRoutes()
	}
	return woke
}

// Called with pr.mu held by both maintenance and payload wakeups. Publish
// the candidate before clearing sleeping so concurrent senders see it.
func (e *Engine) beginPeerWakeLocked(pr *peerRuntime, now time.Time) bool {
	if !pr.sleeping.Load() {
		return false
	}
	pr.lastTrafficAt = now
	ep := pr.reportedPrimary.Endpoint
	if pr.meta.Online && ep.Addr != "" && e.selector.BeginIdleWake(pr.nodeKey, ep, now) {
		wake := &idleWakePath{endpoint: ep, started: now}
		pr.wakePath.Store(wake)
		time.AfterFunc(time.Until(now.Add(peerProbeReplyTTL)), func() {
			if pr.wakePath.CompareAndSwap(wake, nil) && !e.selector.HasVerifiedEndpoint(pr.nodeKey, ep) {
				if e.isRunning() {
					e.recomputeMeshRoutes()
				}
				e.requestImmediateHeartbeat()
			}
		})
	}
	pr.sleeping.Store(false)
	return true
}

type idleWakePath struct {
	endpoint types.Endpoint
	started  time.Time
}

func (e *Engine) pendingWakeEndpoint(pr *peerRuntime, proto types.TransportProto) (types.Endpoint, bool) {
	wake := pr.wakePath.Load()
	if wake == nil {
		return types.Endpoint{}, false
	}
	ep := wake.endpoint
	if (proto != "" && proto != ep.Proto) || !e.hub.HasProto(ep.Proto) || (e.disableUDP && ep.Proto.UsesUDP()) ||
		!e.allowPeerTransport(pr.nodeKey, ep, sourceDirect) || !e.selector.PendingIdleWake(pr.nodeKey, ep, wake.started) {
		return types.Endpoint{}, false
	}
	return ep, true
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
		e.requestImmediateHeartbeat()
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
