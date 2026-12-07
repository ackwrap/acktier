package transport

import (
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

const (
	firstProbeRetry  = 15 * time.Second
	maxProbeRetry    = 5 * time.Minute
	udpStartupWindow = 3 * time.Second
)

// Each reservation represents a real discovery attempt, not a packet loss
// sample. Leave a quick retry for startup and a short window for the three
// datagrams of a coordinated UDP punch. Only a round-trip proof cancels the
// schedule: a successful UDP write says nothing about the remote endpoint.
type candidateRetry struct {
	started time.Time
	delay   time.Duration
}

func (r candidateRetry) due(now time.Time, punch bool) bool {
	if r.delay == udpStartupWindow {
		// Local calibration, inbound reachability challenges and the
		// coordinated punch can race one another during first discovery.
		return true
	}
	return r.delay == 0 || now.Sub(r.started) >= r.delay || (punch && now.Sub(r.started) < 120*time.Millisecond)
}

func (r *candidateRetry) reserve(now time.Time, udp bool) {
	if r.delay != 0 && now.Sub(r.started) < r.delay {
		return // Additional datagram of this punch, not another failed round.
	}
	switch r.delay {
	case 0:
		r.delay = time.Second
		if udp {
			r.delay = udpStartupWindow
		}
	case time.Second, udpStartupWindow:
		r.delay = firstProbeRetry
	default:
		r.delay = min(2*r.delay, maxProbeRetry)
	}
	r.started = now
}

func resetCandidateRetries(paths map[endpointKey]*PathMetrics) {
	for _, pm := range paths {
		pm.retry = candidateRetry{}
	}
}

func (s *Selector) ResetCandidateRetries(peer types.PublicKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	resetCandidateRetries(s.peers[peer])
}

// WakeCandidateProbes opens one early round without forgetting the delay
// reached by an unreachable candidate, on payload wakeup or peer rejoin.
func (s *Selector) WakeCandidateProbes(peer types.PublicKey, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, pm := range s.peers[peer] {
		if pm.retry.delay != 0 {
			pm.retry.started = now.Add(-pm.retry.delay)
		}
	}
}

// AllowCandidateFanout keeps opportunistic control traffic from repeatedly
// dialing an unverified path. Discovery probes own retries after startup.
func (s *Selector) AllowCandidateFanout(peer types.PublicKey, ep types.Endpoint) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ep, ok := s.sanitizeLocked(ep)
	if !ok {
		return false
	}
	pm := s.peers[peer][keyFor(ep)]
	return pm == nil || pm.retry.delay == 0 ||
		(pm.retry.delay == udpStartupWindow && time.Since(pm.retry.started) < udpStartupWindow)
}
