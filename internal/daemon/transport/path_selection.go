package transport

import (
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

const (
	pathSwitchMinImprovementMs = 3.0
	pathSwitchImprovementRatio = 0.05
	pathSwitchSamples          = 2
	pathRecheckLoss            = 0.05
	pathRecheckJitterMs        = 20.0
	pathQueueDelaySlackMs      = 80.0
)

type directPathSelection struct {
	current    *PathMetrics
	challenger *PathMetrics
	wins       int
	lastWin    time.Time
}

func (p *directPathSelection) clearChallenge() {
	p.challenger = nil
	p.wins = 0
	p.lastWin = time.Time{}
}

func (s *Selector) invalidatePathLocked(peer types.PublicKey, pm *PathMetrics) bool {
	// Data-plane write failure on a previously proven path. A repeated
	// failure on an already invalidated address is not another outage.
	recover := pm.lastRxNano.Load() != 0
	pm.proofAt = time.Time{}
	pm.lastRxNano.Store(0)
	pm.unansweredTxNano.Store(0)
	pm.tcpConnID = 0
	if selection := s.preferred[peer]; selection.current == pm {
		delete(s.preferred, peer)
	} else if selection.challenger == pm {
		selection.clearChallenge()
		s.preferred[peer] = selection
	}
	if recover {
		resetCandidateRetries(s.peers[peer])
	}
	return recover
}

// BestQuality keeps a healthy preferred path unless a challenger has
// consistently better measurements. A broken path is replaced immediately.
func (s *Selector) BestQuality(peer types.PublicKey) (PathQuality, bool) {
	now := time.Now()
	s.mu.RLock()
	quality, ok := s.preferredQualityLocked(peer, now)
	if ok {
		s.mu.RUnlock()
		return quality, true
	}
	_, standby := s.bestQualityLocked(peer, "", now)
	s.mu.RUnlock()
	if standby == nil {
		return PathQuality{}, false
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now = time.Now()
	if quality, ok := s.preferredQualityLocked(peer, now); ok {
		return quality, true
	}
	quality, path := s.bestQualityLocked(peer, "", now)
	if path == nil {
		delete(s.preferred, peer)
		return PathQuality{}, false
	}
	s.preferred[peer] = directPathSelection{current: path}
	return quality, true
}

func (s *Selector) preferredQualityLocked(peer types.PublicKey, now time.Time) (PathQuality, bool) {
	current := s.preferred[peer].current
	if current == nil || s.peers[peer][keyFor(current.Endpoint)] != current {
		return PathQuality{}, false
	}
	return current.Quality(now, s.blackholeTimeout)
}

// BestQualityForProto finds the best verified standby of a specific transport,
// independently of the ordinary path preference.
func (s *Selector) BestQualityForProto(peer types.PublicKey, proto types.TransportProto) (PathQuality, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	quality, path := s.bestQualityLocked(peer, proto, time.Now())
	return quality, path != nil
}

// DegradedPathChallenger finds a measured alternative worth rechecking before
// the next steady-state round. It never changes the current selection.
func (s *Selector) DegradedPathChallenger(peer types.PublicKey) ([2]types.Endpoint, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now()
	current, ok := s.preferredQualityLocked(peer, now)
	if !ok || current.HealthyForIdleProbe() {
		return [2]types.Endpoint{}, false
	}
	best, challenger := s.pathChallengerLocked(peer, current, now)
	if challenger == nil {
		return [2]types.Endpoint{}, false
	}
	return [2]types.Endpoint{current.Endpoint, best.Endpoint}, true
}

func (q PathQuality) HealthyForIdleProbe() bool {
	return q.reliabilityTier() == 0 && q.JitterMillis < pathRecheckJitterMs && q.loadPenaltyMs() == 0
}

func clearlyBetterPath(candidate, current PathQuality) bool {
	if tier, currentTier := candidate.reliabilityTier(), current.reliabilityTier(); tier != currentTier {
		return tier < currentTier
	}
	// An idle standby's small packets cannot prove it can replace a path that
	// is currently delivering bulk traffic. Failure bypasses this check.
	queueLooksHealthy := current.JitterMillis < pathRecheckJitterMs &&
		current.RTTMillis <= max(150, candidate.RTTMillis+pathQueueDelaySlackMs)
	if current.reliabilityTier() == 0 && queueLooksHealthy && current.hasDeliverySample() &&
		candidate.Endpoint.Proto != current.Endpoint.Proto && !candidate.hasDeliverySample() &&
		candidate.Load == (types.PathLoad{}) && candidate.ReverseLoad == (types.PathLoad{}) {
		return false
	}
	margin := max(pathSwitchMinImprovementMs, current.EffectiveCostMs*pathSwitchImprovementRatio)
	return current.EffectiveCostMs-candidate.EffectiveCostMs > margin
}

func (q PathQuality) hasDeliverySample() bool {
	return q.Delivery.SentMbps > 0 || q.ReverseDelivery.SentMbps > 0
}

func (q PathQuality) reliabilityTier() int {
	loss := q.RoutingLossRate()
	switch {
	case q.probeBlocked || loss >= .25:
		return 3
	case loss >= .125:
		return 2
	case loss >= pathRecheckLoss:
		return 1
	default:
		return 0
	}
}

func betterPath(candidate, current PathQuality) bool {
	if tier, currentTier := candidate.reliabilityTier(), current.reliabilityTier(); tier != currentTier {
		return tier < currentTier
	}
	return candidate.EffectiveCostMs < current.EffectiveCostMs
}

func (s *Selector) bestQualityLocked(peer types.PublicKey, proto types.TransportProto, now time.Time) (PathQuality, *PathMetrics) {
	var best PathQuality
	var path *PathMetrics
	for _, pm := range s.peers[peer] {
		if proto != "" && pm.Endpoint.Proto != proto {
			continue
		}
		if q, ok := pm.Quality(now, s.blackholeTimeout); ok && (path == nil || betterPath(q, best)) {
			best, path = q, pm
		}
	}
	return best, path
}

func (s *Selector) pathChallengerLocked(peer types.PublicKey, current PathQuality, now time.Time) (PathQuality, *PathMetrics) {
	var best PathQuality
	var path *PathMetrics
	for _, pm := range s.peers[peer] {
		if !pm.hasMeasuredRTT {
			continue
		}
		q, ok := pm.Quality(now, s.blackholeTimeout)
		if ok && q.Endpoint != current.Endpoint && clearlyBetterPath(q, current) && (path == nil || betterPath(q, best)) {
			best, path = q, pm
		}
	}
	return best, path
}

// Only new scored replies on the challenger advance the switch. Route lookups
// and the other endpoint's reports cannot count the same measurement twice.
func (s *Selector) observePathSampleLocked(peer types.PublicKey, sampled *PathMetrics, now time.Time) {
	selection := s.preferred[peer]
	if selection.current == nil {
		return
	}
	current, ok := s.preferredQualityLocked(peer, now)
	if !ok {
		delete(s.preferred, peer)
		return
	}
	_, challenger := s.pathChallengerLocked(peer, current, now)
	if challenger == nil {
		selection.clearChallenge()
		s.preferred[peer] = selection
		return
	}
	if selection.challenger != challenger || now.Sub(selection.lastWin) > PathActiveTTL {
		selection.clearChallenge()
		selection.challenger = challenger
	}
	if sampled == challenger {
		selection.wins++
		selection.lastWin = now
		if selection.wins >= pathSwitchSamples {
			selection = directPathSelection{current: challenger}
		}
	}
	s.preferred[peer] = selection
}
