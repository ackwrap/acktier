package transport

import (
	"net"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

// TCPPath identifies one established TCP stream, not a redialable address.
type TCPPath struct {
	Endpoint types.Endpoint
	ConnID   uint64
}

// RecordTCPConnectionFailure cannot invalidate a newly verified replacement
// which happens to have the same remote address.
func (s *Selector) RecordTCPConnectionFailure(peer types.PublicKey, path TCPPath) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if pm := s.peers[peer][keyFor(path.Endpoint)]; pm != nil && pm.tcpConnID == path.ConnID {
		return s.invalidatePathLocked(peer, pm)
	}
	return false
}

// TCPPathPair returns the active primary and one other verified stream to
// the same peer host. Stable connection ordering keeps flows on the same
// stream when the scores of the two paths swap.
func (s *Selector) TCPPathPair(peer types.PublicKey, primary types.Endpoint) ([2]TCPPath, bool) {
	var pair [2]TCPPath
	if primary.Proto != types.ProtoTCP {
		return pair, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	paths := s.peers[peer]
	best := paths[keyFor(primary)]
	if best == nil || best.tcpConnID == 0 {
		return pair, false
	}
	now := time.Now()
	bestQuality, alive := best.Quality(now, s.blackholeTimeout)
	if !alive {
		return pair, false
	}
	// A badly degraded stream would block the common TUN writer when
	// its send queue fills. Use the ordinary best-path policy in that case.
	alternateCostLimit := bestQuality.EffectiveCostMs + max(25, bestQuality.RTTMillis/2)
	host, _, _ := net.SplitHostPort(primary.Addr)
	var alternate *PathMetrics
	var alternateCost float64
	for _, pm := range paths {
		if pm == best || pm.Endpoint.Proto != types.ProtoTCP || pm.tcpConnID == 0 || pm.tcpConnID == best.tcpConnID {
			continue
		}
		if otherHost, _, _ := net.SplitHostPort(pm.Endpoint.Addr); otherHost != host {
			continue
		}
		if q, alive := pm.Quality(now, s.blackholeTimeout); alive && q.EffectiveCostMs <= alternateCostLimit && (alternate == nil ||
			q.EffectiveCostMs < alternateCost || q.EffectiveCostMs == alternateCost && pm.tcpConnID < alternate.tcpConnID) {
			alternate = pm
			alternateCost = q.EffectiveCostMs
		}
	}
	if alternate == nil {
		return pair, false
	}
	pair[0] = TCPPath{Endpoint: best.endpointSnapshot(), ConnID: best.tcpConnID}
	pair[1] = TCPPath{Endpoint: alternate.endpointSnapshot(), ConnID: alternate.tcpConnID}
	if pair[0].ConnID > pair[1].ConnID {
		pair[0], pair[1] = pair[1], pair[0]
	}
	return pair, true
}

// CanReuseTCPPaths confirms that both exact connections still exist and
// haven't shown a recent congestion-window collapse. At least one stream
// must also have native telemetry proving that it is delivering bulk traffic.
func (d *TCPDriver) CanReuseTCPPaths(paths [2]TCPPath, now time.Time) bool {
	if d.proto != types.ProtoTCP {
		return false
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	hasBulk := false
	for _, path := range paths {
		tc := d.conns[path.Endpoint.Addr]
		if tc == nil || tc.id != path.ConnID {
			return false
		}
		ready, bulk := tc.sendBuffer.reuseStatus(now)
		if !ready {
			return false
		}
		hasBulk = hasBulk || bulk
	}
	return hasBulk
}

func (h *Hub) CanReuseTCPPaths(paths [2]TCPPath, now time.Time) bool {
	driver, ok := h.Driver(types.ProtoTCP).(interface {
		CanReuseTCPPaths([2]TCPPath, time.Time) bool
	})
	return ok && driver.CanReuseTCPPaths(paths, now)
}

// TCPWriteStalled reports sustained send-queue congestion on the current
// connection, as measured by the native TCP stack where available.
func (d *TCPDriver) TCPWriteStalled(addr string, now time.Time) bool {
	if d.proto != types.ProtoTCP {
		return false
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	tc := d.conns[addr]
	return tc != nil && tc.sendBuffer.stalled(now)
}

func (h *Hub) TCPWriteStalled(ep types.Endpoint, now time.Time) bool {
	driver, ok := h.Driver(ep.Proto).(interface {
		TCPWriteStalled(string, time.Time) bool
	})
	return ok && driver.TCPWriteStalled(ep.Addr, now)
}
