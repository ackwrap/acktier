package engine

import (
	"github.com/ackwrap/acktier/pkg/types"
)

// Dispatch before blocking socket writes, including TUN origin and exit
// return traffic. The queue owns the encrypted bytes; the producer is free
// to reuse its batch immediately. Workers re-evaluate routes at send time.
func (e *Engine) enqueueLocalStreamFrames(pr *peerRuntime, wire [][]byte, flows []uint64, reply returnRoute) bool {
	if len(wire) == 0 || !e.hub.HasProto(types.ProtoTCP) && !e.hub.HasProto(types.ProtoAnyTLS) {
		return false
	}
	peer := pr.nodeKey
	ep := reply.direct
	if !e.pinnedPeerRelay(peer).IsZero() {
		plan, _, ok := e.resolveOutboundMeshPlan(peer)
		if !ok {
			return false
		}
		peer, ep = plan.nextHop, plan.endpoint
	} else if reply.hasMesh() {
		plan, ok := e.resolveReturnMeshPlan(peer, reply)
		if !ok {
			return false
		}
		peer, ep = plan.nextHop, plan.endpoint
	} else if !reply.hasDirect() {
		decision, direct, _, _ := e.peekPathDecision(pr, peer)
		if decision == pathDecisionPeerMesh {
			plan, _, ok := e.resolveOutboundMeshPlan(peer)
			if !ok {
				return false
			}
			peer, ep = plan.nextHop, plan.endpoint
		} else if decision == pathDecisionDirect {
			ep = direct
		} else {
			return false
		}
	}
	if (ep.Proto != types.ProtoTCP && ep.Proto != types.ProtoAnyTLS) || !e.hub.HasPeerLane(ep, peer, 0) {
		return false
	}
	lease := e.controlUntil.Load()
	var items [maxOutboundBatch]queuedRelayFrame
	var saved *returnRoute
	if reply.active() {
		saved = &reply
	}
	for i := 0; i < len(wire); {
		n := min(len(wire)-i, len(items))
		for j := range n {
			f := &items[j]
			*f = queuedRelayFrame{localPeer: pr, localReply: saved, ep: ep, lease: lease}
			f.frame.Inner, f.poolBuf = cloneRelayInnerOwned(wire[i+j])
			if len(flows) != 0 {
				f.localFlow = flows[i+j]
			}
		}
		e.relayQueues.enqueueFramesFrom(e, ep.Proto, peer, items[:n])
		i += n
	}
	return true
}

func (e *Engine) flushLocalStreamFrames(items []queuedRelayFrame) {
	var packets [maxOutboundBatch][]byte
	var flows [maxOutboundBatch]uint64
	for len(items) > 0 {
		first := items[0]
		var reply returnRoute
		if first.localReply != nil {
			reply = *first.localReply
		}
		n := 0
		for _, it := range items {
			if it.localPeer != first.localPeer || it.lease != first.lease ||
				(it.localReply == nil) != (first.localReply == nil) || it.localReply != nil && *it.localReply != reply {
				break
			}
			packets[n], flows[n] = it.frame.Inner, it.localFlow
			n++
		}
		if e.isLeaseActive(first.lease) && e.getPeerRuntime(first.localPeer.nodeKey) == first.localPeer {
			e.sendDataBatchNow(first.localPeer, packets[:n], flows[:n], reply)
		}
		items = items[n:]
	}
}
