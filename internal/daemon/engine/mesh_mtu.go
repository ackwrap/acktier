package engine

import (
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

func (e *Engine) localDatagramBudget(pr *peerRuntime, ep types.Endpoint) int {
	switch ep.Proto {
	case types.ProtoHY2:
		if d, ok := e.hub.Driver(ep.Proto).(interface{ DatagramPayloadLimit(string) int }); ok {
			return d.DatagramPayloadLimit(ep.Addr)
		}
	case types.ProtoUDP:
		if pr != nil {
			if probe := pr.pathMTU.Load(); probe != nil && probe.ep == ep {
				return probe.mtu + protocol.DataWireOverhead
			}
		}
		return tun.MinPathMTU + protocol.DataWireOverhead
	}
	return 0
}

func (e *Engine) reportDatagramBudget(pr *peerRuntime, protos []types.TransportProto) types.DatagramBudget {
	var limits types.DatagramBudget
	for _, proto := range protos {
		if proto != types.ProtoUDP && proto != types.ProtoHY2 {
			continue
		}
		q, ok := e.selector.BestQualityForProto(pr.nodeKey, proto)
		if !ok {
			continue
		}
		size := uint16(min(e.localDatagramBudget(pr, q.Endpoint), protocol.MaxFrameSize))
		if proto == types.ProtoUDP {
			limits.UDP = size
		} else {
			limits.HY2 = size
		}
	}
	return limits
}

// Only lower the MSS based on remote hints. Missing or stale
// reports never change route selection or authorize traffic.
func (e *Engine) remoteDatagramBudget(from, to types.PeerRouteHop) int {
	if to.Proto == types.ProtoTCP || to.Proto == types.ProtoAnyTLS {
		return 0
	}
	pr := e.getPeerRuntime(from.Target)
	if pr != nil {
		pr.mu.RLock()
		defer pr.mu.RUnlock()
		for _, link := range pr.meta.Links {
			if link.Target != to.Target {
				continue
			}
			proto := to.Proto
			if proto == "" {
				proto = link.Proto
			}
			var size uint16
			switch proto {
			case types.ProtoUDP:
				size = link.DatagramBudget.UDP
			case types.ProtoHY2:
				size = link.DatagramBudget.HY2
			default:
				return 0
			}
			if size >= 576 {
				return int(size)
			}
			break
		}
	}
	return tun.MinPathMTU + protocol.DataWireOverhead
}

// A first-hop-only pin does not constrain the downstream transport.
func streamMeshOnly(hops []types.PeerRouteHop) bool {
	if len(hops) < 2 {
		return false
	}
	for _, hop := range hops {
		if hop.Proto != types.ProtoTCP && hop.Proto != types.ProtoAnyTLS {
			return false
		}
	}
	return true
}
