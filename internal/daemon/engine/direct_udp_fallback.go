package engine

import (
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	directUDPFallbackIdle      = 5 * time.Second
	directUDPFallbackRetry     = 3 * time.Second
	directUDPFallbackDegrade   = 2 * time.Second
	directUDPFallbackEnterLoss = 0.10
	directUDPFallbackExitLoss  = 0.25
)

type directUDPFallback struct {
	endpoint types.Endpoint
	lastTx   atomic.Int64
	badSince atomic.Int64
}

// tryDirectUDPFallback is called only by the TUN reader, after routing picked
// direct TCP. Require real send congestion before steering concurrent flows.
func (e *Engine) tryDirectUDPFallback(pr *peerRuntime, tcp types.Endpoint, rtt float64, now time.Time, concurrent bool) (types.Endpoint, bool) {
	if !concurrent || e.disableUDP || now.UnixNano() < pr.udpFallbackRetryUntil.Load() ||
		!e.hub.HasProto(types.ProtoUDP) || !e.hub.TCPWriteStalled(tcp, now) {
		return types.Endpoint{}, false
	}
	pr.udpFallbackRetryUntil.Store(now.Add(directUDPFallbackRetry).UnixNano())
	udp, ok := e.selector.BestQualityForProto(pr.nodeKey, types.ProtoUDP)
	if !ok || udp.LossRate > directUDPFallbackEnterLoss || udp.EffectiveCostMs > rtt+max(50, rtt) {
		return types.Endpoint{}, false
	}
	fallback := &directUDPFallback{endpoint: udp.Endpoint}
	fallback.lastTx.Store(now.UnixNano())
	pr.udpFallback.Store(fallback)
	return udp.Endpoint, true
}

// preferDirectUDPFallback keeps a healthy UDP choice for the active transfer.
// An idle or no longer verified path returns to the ordinary choice. Ignore
// jitter in the exit threshold: bulk UDP can queue its own probes.
func (e *Engine) preferDirectUDPFallback(pr *peerRuntime, best transport.PathQuality) transport.PathQuality {
	if pr == nil || e.disableUDP || (best.Endpoint.Proto != types.ProtoTCP && best.Endpoint.Proto != types.ProtoUDP) {
		return best
	}
	fallback := pr.udpFallback.Load()
	if fallback == nil {
		return best
	}
	now := time.Now()
	if now.UnixNano()-fallback.lastTx.Load() < int64(directUDPFallbackIdle) && e.hub.HasProto(types.ProtoUDP) {
		if udp, ok := e.selector.EndpointQuality(pr.nodeKey, fallback.endpoint); ok {
			healthy := udp.LossRate <= directUDPFallbackExitLoss && udp.RTTMillis <= best.RTTMillis+max(100, best.RTTMillis*2)
			if healthy {
				fallback.badSince.Store(0)
				return udp
			}
			fallback.badSince.CompareAndSwap(0, now.UnixNano())
			if now.UnixNano()-fallback.badSince.Load() < int64(directUDPFallbackDegrade) {
				return udp
			}
		}
	}
	if pr.udpFallback.CompareAndSwap(fallback, nil) {
		pr.udpFallbackRetryUntil.Store(now.Add(directUDPFallbackRetry).UnixNano())
	}
	return best
}

func (pr *peerRuntime) refreshDirectUDPFallback(ep types.Endpoint) {
	if fallback := pr.udpFallback.Load(); fallback != nil && fallback.endpoint.Addr == ep.Addr {
		fallback.lastTx.Store(time.Now().UnixNano())
	}
}
