package engine

import (
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

const idlePeerAfter = time.Minute
const idleCandidateInterval = 5 * time.Minute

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
	pr.mu.Lock()
	active, woke := pr.probeActivityLocked(now)
	previous := pr.lastMaintenancePath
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
	primaryDue := direct && now.Sub(pr.lastIdleDirectProbe) >= 25*time.Second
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
