package engine

import (
	"context"
	"time"
)

const busyPathProbeBytes = 32 << 10

type busyPathProbeState struct {
	bytes uint64
	last  time.Time
}

// Each round gives one busy peer short, measured RTT probes on its verified
// paths. Small probes must keep checking for queues even when real traffic is
// trickling through and an older idle RTT still looks healthy.
func (e *Engine) probeBusyPaths(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	previous := make(map[*peerRuntime]busyPathProbeState)
	current := make(map[*peerRuntime]busyPathProbeState)
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			var selected *peerRuntime
			var waking []*peerRuntime
			e.mu.RLock()
			for _, pr := range e.peersByKey {
				pr.mu.Lock()
				_, woke := pr.probeActivityLocked(now)
				pr.mu.Unlock()
				if woke {
					waking = append(waking, pr)
				}
				total := pr.txBytes.Load() + pr.rxBytes.Load()
				old, exists := previous[pr]
				current[pr] = busyPathProbeState{bytes: total, last: old.last}
				if exists && total >= old.bytes && total-old.bytes >= busyPathProbeBytes &&
					(selected == nil || old.last.Before(previous[selected].last)) {
					selected = pr
				}
			}
			e.mu.RUnlock()
			if len(waking) != 0 {
				e.wakeMeshRTT()
			}
			for _, pr := range waking {
				e.selector.WakeCandidateProbes(pr.nodeKey, now)
				e.probePeerCandidates(pr.nodeKey, e.selector.AllCandidates(pr.nodeKey), true)
			}
			if selected != nil {
				state := current[selected]
				state.last = now
				current[selected] = state
				e.probePeerCandidates(selected.nodeKey, e.selector.BusyProbeEndpoints(selected.nodeKey), true)
			}
			previous, current = current, previous
			clear(current)
		}
	}
}
