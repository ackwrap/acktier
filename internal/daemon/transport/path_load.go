package transport

import (
	"math/bits"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	PathLoadDemandBytes = 128 << 10
	PathLoadTimeout     = 2 * time.Second
	pathLoadFreshness   = 90 * time.Second
)

type pathLoad struct {
	pending        uint64
	started        time.Time
	baseline       time.Duration
	receivedID     uint64
	receivedStamp  int64
	receivedFrames uint16
	first, last    time.Time
	sampled        time.Time
	samples        int
	mbps, loss     float64
}

// LoadProbeEndpoints picks one recently measured, capable endpoint per
// transport. Always include the actual preferred endpoint if it can be tested.
func (s *Selector) LoadProbeEndpoints(peer types.PublicKey) []types.Endpoint {
	return s.verifiedProbeEndpoints(peer, true)
}

func (s *Selector) BusyProbeEndpoints(peer types.PublicKey) []types.Endpoint {
	return s.verifiedProbeEndpoints(peer, false)
}

func (s *Selector) verifiedProbeEndpoints(peer types.PublicKey, requireLoadSupport bool) []types.Endpoint {
	preferred, ok := s.BestQuality(peer)
	if !ok {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now()
	best := make(map[types.TransportProto]PathQuality)
	for _, pm := range s.peers[peer] {
		if requireLoadSupport && (!pm.hasMeasuredRTT || !pm.delivery.lastReport.HasSent || now.Sub(pm.delivery.lastProbe) > PathActiveTTL) {
			continue
		}
		q, ok := pm.Quality(now, s.blackholeTimeout)
		if !ok {
			continue
		}
		old, found := best[q.Endpoint.Proto]
		if !found || q.Endpoint == preferred.Endpoint ||
			(old.Endpoint != preferred.Endpoint && betterPath(q, old)) {
			best[q.Endpoint.Proto] = q
		}
	}
	if requireLoadSupport && len(best) < 2 {
		return nil
	}
	ends := make([]types.Endpoint, 0, len(best))
	for _, q := range best {
		ends = append(ends, q.Endpoint)
	}
	return ends
}

func (s *Selector) BeginPathLoad(peer types.PublicKey, ep types.Endpoint, id uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	pm := s.peers[peer][keyFor(ep)]
	now := time.Now()
	if pm == nil || id == 0 || !pm.hasMeasuredRTT || !pm.delivery.lastReport.HasSent ||
		now.Sub(pm.load.started) < PathLoadTimeout {
		return false
	}
	if _, ok := pm.Quality(now, s.blackholeTimeout); !ok {
		return false
	}
	pm.load.pending, pm.load.started = id, now
	pm.load.baseline = time.Duration(pm.smoothedRTTMicros.Load()) * time.Microsecond
	return true
}

func (s *Selector) RecordPathLoadFrame(peer types.PublicKey, ep types.Endpoint, frame protocol.PathLoadFrame) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pm := s.peers[peer][keyFor(ep)]
	now := time.Now()
	if pm == nil || frame.Index >= protocol.PathLoadFrames || frame.SentAt < pm.load.receivedStamp {
		return
	}
	if _, ok := pm.Quality(now, s.blackholeTimeout); !ok {
		return
	}
	l := &pm.load
	if frame.SentAt > l.receivedStamp {
		l.receivedID, l.receivedStamp, l.receivedFrames = frame.ID, frame.SentAt, 0
		l.first, l.last = now, now
	}
	bit := uint16(1) << frame.Index
	if l.receivedID == frame.ID && now.Sub(l.first) <= PathLoadTimeout && l.receivedFrames&bit == 0 {
		l.receivedFrames |= bit
		l.last = now
	}
}

func (s *Selector) PathLoadReport(peer types.PublicKey, ep types.Endpoint, id uint64) (int, time.Duration) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if pm := s.peers[peer][keyFor(ep)]; pm != nil && pm.load.receivedID == id && time.Since(pm.load.first) <= PathLoadTimeout {
		return bits.OnesCount16(pm.load.receivedFrames), pm.load.last.Sub(pm.load.first)
	}
	return 0, 0
}

// CompletePathLoad consumes a report only on the verified endpoint that was
// tested. The receiver's dispersion and local RTT-adjusted elapsed time avoid
// comparing raw RTT as if it were transfer time.
func (s *Selector) CompletePathLoad(peer types.PublicKey, ep types.Endpoint, id uint64, received int, span time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pm := s.peers[peer][keyFor(ep)]
	if pm == nil || id == 0 || pm.load.pending != id || received < 0 || received > protocol.PathLoadFrames ||
		span < 0 || span > PathLoadTimeout {
		return
	}
	l := &pm.load
	l.pending = 0
	now := time.Now()
	elapsed := now.Sub(l.started)
	if elapsed > PathLoadTimeout {
		return
	}
	// Rate is capped: this short burst can discriminate slow links, but
	// cannot measure peak capacity or reliably rank already-fast paths.
	transferTime := max(span, elapsed-l.baseline, 8*time.Millisecond)
	mbps := float64(received*protocol.PathLoadFrameSize*8) / transferTime.Seconds() / 1e6
	loss := 1 - float64(received)/protocol.PathLoadFrames
	if now.Sub(l.sampled) > pathLoadFreshness {
		l.mbps, l.loss, l.samples = mbps, loss, 1
	} else {
		l.mbps = (l.mbps + mbps) / 2
		l.loss = (l.loss + loss) / 2
		l.samples = 2
	}
	l.sampled = now
}

func (l *pathLoad) quality(now time.Time) types.PathLoad {
	if l.samples < 2 || now.Sub(l.sampled) > pathLoadFreshness {
		return types.PathLoad{}
	}
	return types.PathLoad{Mbps: l.mbps, Loss: l.loss}
}
