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

func (r candidateRetry) due(now time.Time, proto types.TransportProto, punch bool) bool {
	elapsed := now.Sub(r.started)
	return elapsed >= r.delay || (proto == types.ProtoUDP &&
		(r.delay == udpStartupWindow || (punch && elapsed < 120*time.Millisecond)))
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
// dialing an unverified path. Reserve the first connection-oriented send
// under the same lock as discovery so simultaneous fan-outs cannot all dial.
func (s *Selector) AllowCandidateFanout(peer types.PublicKey, ep types.Endpoint) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	ep, ok := s.sanitizeLocked(ep)
	if !ok {
		return false
	}
	now := time.Now()
	pm := s.ensurePathLocked(peer, ep)
	if pm.retry.delay != 0 {
		return ep.Proto == types.ProtoUDP && pm.retry.delay == udpStartupWindow && now.Sub(pm.retry.started) < udpStartupWindow
	}
	if ep.Proto != types.ProtoUDP {
		if _, verified := pm.Quality(now, s.blackholeTimeout); !verified {
			pm.retry.reserve(now, false)
		}
	}
	return true
}
