package engine

import (
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

const idlePeerAfter = time.Minute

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

func (e *Engine) probeMaintenancePeer(peer types.PublicKey, now time.Time) {
	pr := e.getPeerRuntime(peer)
	if pr == nil {
		return
	}
	q, direct := e.directPathQuality(pr, peer)
	pr.mu.Lock()
	active, _ := pr.probeActivityLocked(now)
	if direct && q.HealthyForIdleProbe() && !active {
		// 15s ticker: tolerate scheduler jitter around the second tick. The
		// selected path needs a response before the selector's 45s active TTL.
		due := now.Sub(pr.lastIdleDirectProbe) >= 25*time.Second
		if due {
			pr.lastIdleDirectProbe = now
		}
		pr.mu.Unlock()
		if due {
			e.probePeerCandidates(peer, []types.Endpoint{q.Endpoint}, true)
		}
		return
	}
	pr.lastIdleDirectProbe = time.Time{}
	pr.mu.Unlock()
	e.probePeerCandidates(peer, e.selector.AllCandidates(peer), true)
}
