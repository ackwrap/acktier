package transport

import (
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

const pathMeasurementInterval = 500 * time.Millisecond
const pathProbeBlockHold = 8 * time.Second

type probeSlot struct {
	id        uint64
	sentAt    time.Time
	acked     bool
	idle      bool
	sentBytes uint64
}

type probeHistory struct {
	slots [16]probeSlot
	next  uint8
}

func (h *probeHistory) add(probe probeSlot) {
	h.slots[h.next] = probe
	h.next = (h.next + 1) % uint8(len(h.slots))
}

func (h *probeHistory) find(probeID uint64) *probeSlot {
	for i := range h.slots {
		if slot := &h.slots[i]; slot.id == probeID {
			return slot
		}
	}
	return nil
}

func (pm *PathMetrics) findProbe(probeID uint64) (*probeSlot, bool) {
	if pm.pendingMeasurement.id == probeID {
		return &pm.pendingMeasurement, true
	}
	if slot := pm.measurements.find(probeID); slot != nil {
		return slot, true
	}
	return pm.verification.find(probeID), false
}

// BeginProbe reserves a round-trip proof before sending it. Diagnostic and
// discovery traffic has a separate history and cannot fill the loss window.
// ep must be a sanitized candidate.
func (s *Selector) BeginProbe(peer types.PublicKey, ep types.Endpoint, probeID uint64, measure bool) bool {
	return s.beginProbe(peer, ep, probeID, measure, false, false, false)
}

// BeginCandidateProbe applies discovery backoff without changing measurement
// cadence on verified paths. Concurrent senders share one reservation.
func (s *Selector) BeginCandidateProbe(peer types.PublicKey, ep types.Endpoint, probeID uint64, measure, punch bool) bool {
	return s.beginProbe(peer, ep, probeID, measure, true, punch, false)
}

// BeginIdleMeasurement still samples RTT, but an isolated missed keepalive
// must not by itself penalize an otherwise healthy route.
func (s *Selector) BeginIdleMeasurement(peer types.PublicKey, ep types.Endpoint, probeID uint64) bool {
	return s.beginProbe(peer, ep, probeID, true, true, false, true)
}

func (s *Selector) beginProbe(peer types.PublicKey, ep types.Endpoint, probeID uint64, measure, discovery, punch, idle bool) bool {
	if probeID == 0 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ep, ok := s.sanitizeLocked(ep)
	if !ok {
		return false
	}
	now := time.Now()
	pm := s.ensurePathLocked(peer, ep)
	if measure && (pm.pendingMeasurement.id != 0 || now.Sub(pm.lastMeasuredTx) < pathMeasurementInterval) {
		return false
	}
	if discovery {
		if _, verified := pm.Quality(now, s.blackholeTimeout); !verified {
			if !pm.retry.due(now, ep.Proto, punch) {
				return false
			}
			pm.retry.reserve(now, ep.Proto == types.ProtoUDP)
		}
	}
	probe := probeSlot{id: probeID, sentAt: now, idle: idle}
	if !measure {
		pm.verification.add(probe)
		return true
	}
	pm.lastMeasuredTx = now
	probe.sentBytes = pm.delivery.sent.Load()
	pm.pendingMeasurement = probe
	return true
}

// FinishProbe confirms a successful send. A local failure or a skipped send
// never enters the loss calculation. A Pong can arrive before Send returns.
func (s *Selector) FinishProbe(peer types.PublicKey, ep types.Endpoint, probeID uint64, sent bool) {
	if probeID == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	pm := s.peers[peer][keyFor(ep)]
	if pm == nil {
		return
	}
	if slot, _ := pm.findProbe(probeID); slot != nil && !slot.acked && !slot.sentAt.Before(pm.proofAt) {
		if !sent {
			pm.proofAt = time.Time{}
		} else if pm.proofProbe.IsZero() {
			pm.proofProbe = slot.sentAt
		} else if pm.proofConfirmation.IsZero() && slot.sentAt.Sub(pm.proofProbe) >= proofReplyTimeout {
			pm.proofConfirmation = slot.sentAt
		}
	}
	if pm.pendingMeasurement.id == probeID {
		if sent {
			pm.measurements.add(pm.pendingMeasurement)
		}
		pm.pendingMeasurement = probeSlot{}
	} else if !sent {
		if slot := pm.verification.find(probeID); slot != nil && !slot.acked {
			*slot = probeSlot{}
		}
	}
}

const proofReplyTimeout = 15 * time.Second

func (pm *PathMetrics) reportable(now time.Time, primary bool) bool {
	deadline := pm.proofProbe
	if primary {
		deadline = pm.proofConfirmation
	}
	return !pm.proofAt.IsZero() && (deadline.IsZero() || now.Sub(deadline) <= proofReplyTimeout)
}

func (s *Selector) HasIdleProof(peer types.PublicKey, ep types.Endpoint) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	pm := s.peers[peer][keyFor(ep)]
	return pm != nil && pm.reportable(time.Now(), true)
}

// BeginIdleWake bounds the use of an expired, previously proven address
// while a payload-triggered probe is in flight. A new round trip clears
// both timestamps; a write error, replacement or roam invalidates the proof.
func (s *Selector) BeginIdleWake(peer types.PublicKey, ep types.Endpoint, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	pm := s.peers[peer][keyFor(ep)]
	if pm == nil || !pm.reportable(now, true) || !pm.proofConfirmation.IsZero() {
		return false
	}
	if _, live := pm.Quality(now, s.blackholeTimeout); live {
		return false
	}
	pm.proofProbe, pm.proofConfirmation = now, now
	return true
}

func (s *Selector) PendingIdleWake(peer types.PublicKey, ep types.Endpoint, started time.Time) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	pm := s.peers[peer][keyFor(ep)]
	return pm != nil && !pm.proofAt.IsZero() && pm.proofConfirmation == started &&
		time.Since(started) < proofReplyTimeout
}

// AwaitingIdleConfirmation prevents deep sleep from abandoning a real probe
// after only one miss. Once two probes time out there is no proof to preserve.
func (s *Selector) AwaitingIdleConfirmation(peer types.PublicKey, ep types.Endpoint) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	pm := s.peers[peer][keyFor(ep)]
	return pm != nil && !pm.proofProbe.IsZero() && pm.reportable(time.Now(), true)
}

// A probe that could not be written does not count as network packet loss.
// A sustained local write stall is nevertheless evidence of a congested path.
func (s *Selector) RecordProbeBackpressure(peer types.PublicKey, ep types.Endpoint) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if pm := s.peers[peer][keyFor(ep)]; pm != nil {
		pm.probeBlockedUntil = time.Now().Add(pathProbeBlockHold)
	}
}

func (pm *PathMetrics) acknowledgeProbe(slot *probeSlot, measured, exact bool) {
	slot.acked = true
	if slot == &pm.pendingMeasurement {
		if exact {
			pm.measurements.add(*slot)
		}
		*slot = probeSlot{}
	} else if measured && !exact {
		*slot = probeSlot{}
	}
}

// ValidateAndRecordProbeRxExact consumes an authenticated reply once. Only a
// measured round trip to the exact endpoint contributes to its scoring history.
func (s *Selector) ValidateAndRecordProbeRxExact(peer types.PublicKey, rawEp types.Endpoint, probeID, connID uint64, maxAge time.Duration) (rtt time.Duration, accepted bool, exact bool) {
	return s.ValidateProbeDelivery(peer, rawEp, probeID, connID, maxAge, PathDeliveryReport{})
}

func (s *Selector) ValidateProbeDelivery(peer types.PublicKey, rawEp types.Endpoint, probeID, connID uint64, maxAge time.Duration, delivery PathDeliveryReport) (rtt time.Duration, accepted bool, exact bool) {
	if probeID == 0 {
		return 0, false, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ep, ok := s.sanitizeLocked(rawEp)
	if !ok {
		return 0, false, false
	}
	if ep.Proto != types.ProtoTCP {
		connID = 0
	}
	now := time.Now()
	paths := s.peers[peer]
	key := keyFor(ep)
	if pm := paths[key]; pm != nil {
		if slot, measured := pm.findProbe(probeID); slot != nil && !slot.acked {
			age := now.Sub(slot.sentAt)
			if age < 0 || (maxAge > 0 && age > maxAge) {
				return 0, false, false
			}
			if measured {
				pm.delivery.observe(slot.sentAt, slot.sentBytes, delivery)
			}
			pm.acknowledgeProbe(slot, measured, true)
			s.applyProbeMetricsLocked(pm, ep, now, age, measured)
			pm.tcpConnID = connID
			if measured {
				s.observePathSampleLocked(peer, pm, now)
			}
			return age, true, true
		}
	}

	// A NAT-rebound reply may verify the observed address. It is inconclusive
	// for the originally probed address, so neither path gets a scored sample.
	for _, probed := range paths {
		if probed.Endpoint.Proto != ep.Proto {
			continue
		}
		slot, measured := probed.findProbe(probeID)
		if slot == nil || slot.acked {
			continue
		}
		age := now.Sub(slot.sentAt)
		if age < 0 || (maxAge > 0 && age > maxAge) {
			return 0, false, false
		}
		probed.acknowledgeProbe(slot, measured, false)
		pm := s.ensurePathLocked(peer, ep)
		s.applyProbeMetricsLocked(pm, ep, now, age, false)
		pm.tcpConnID = connID
		return age, true, false
	}
	return 0, false, false
}

func (s *Selector) applyProbeMetricsLocked(pm *PathMetrics, ep types.Endpoint, now time.Time, rtt time.Duration, measured bool) {
	// Reachability proof can seed an unmeasured path, but subsequent
	// verification traffic does not change its smoothed RTT or jitter.
	if measured {
		if !pm.hasMeasuredRTT {
			// Replace the provisional verification RTT with the first
			// comparable sample, rather than averaging the two.
			pm.smoothedRTTMicros.Store(0)
			pm.jitterMicros.Store(0)
			pm.hasMeasuredRTT = true
		}
	} else if pm.smoothedRTTMicros.Load() > 0 {
		rtt = 0
	}
	s.applyMetricsLocked(pm, ep, now, rtt)
}
