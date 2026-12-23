package engine

import (
	"context"
	"slices"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

type localDataPath struct {
	singleFIFO   bool
	decision     pathDecisionKind
	ep           types.Endpoint
	mesh         *outboundMeshPlan
	reverse      returnRoute
	sameProtocol bool
	ordinary     bool
	fallback     bool // resume after direct attempts, without replaying sent packets
}

func (e *Engine) enqueueLocalStreamFrames(pr *peerRuntime, wire [][]byte, flows []uint64, path localDataPath) {
	// A single carrier must not reorder a flow across priority/size changes.
	path.singleFIFO = !e.hub.CanScheduleStream(path.ep.Proto)
	peer := pr.nodeKey
	if path.mesh != nil {
		peer = path.mesh.nextHop
	}
	lease := e.controlUntil.Load()
	var items [maxOutboundBatch]queuedRelayFrame
	for i := 0; i < len(wire); {
		n := min(len(wire)-i, len(items))
		for j := range n {
			f := &items[j]
			*f = queuedRelayFrame{localPeer: pr, localPath: &path, ep: path.ep, lease: lease}
			f.frame.Inner, f.poolBuf = cloneRelayInnerOwned(wire[i+j])
			if len(flows) != 0 {
				f.localFlow = flows[i+j]
			}
		}
		e.relayQueues.enqueueFramesFrom(e, path.ep.Proto, peer, items[:n])
		i += n
	}
}

func (e *Engine) flushLocalStreamFrames(items []queuedRelayFrame) {
	var packets [maxOutboundBatch][]byte
	var flows [maxOutboundBatch]uint64
	for len(items) > 0 {
		first := items[0]
		n := 0
		for _, it := range items {
			if it.localPeer != first.localPeer || it.lease != first.lease ||
				(it.localPath != first.localPath && *it.localPath != *first.localPath) {
				break
			}
			packets[n], flows[n] = it.frame.Inner, it.localFlow
			n++
		}
		if e.isLeaseActive(first.lease) && e.getPeerRuntime(first.localPeer.nodeKey) == first.localPeer {
			path := *first.localPath
			if e.localStreamPathValid(first.localPeer, path) {
				e.sendLocalDataOnPath(first.localPeer, packets[:n], flows[:n], path)
			} else if path.reverse.hasMesh() {
				// A vanished reverse hop is a failed attempt with zero frames written.
				e.retryLocalReverse(first.localPeer, packets[:n], flows[:n], path.reverse)
			}
		}
		items = items[n:]
	}
}

// Revalidate the queued hop against current authorization and configuration.
// Never replay a fresh ordinary route selection from an unrelated stream shard.
func (e *Engine) localStreamPathValid(pr *peerRuntime, path localDataPath) bool {
	if path.fallback || path.mesh == nil && path.decision != pathDecisionDirect {
		// sendFallback rechecks pinned routes, direct-only and transport policy.
		return true
	}
	if path.mesh == nil {
		return e.pinnedPeerRelay(pr.nodeKey).IsZero() && e.relayEndpointUsable(pr.nodeKey, path.ep, "")
	}
	var current outboundMeshPlan
	var ok bool
	if path.reverse.hasMesh() {
		current, ok = e.resolveReturnMeshPlan(pr.nodeKey, path.reverse)
	} else {
		if e.peerDirectOnly(pr.nodeKey) || e.fixedPeerTransport(pr) != "" && e.pinnedPeerRelay(pr.nodeKey).IsZero() {
			return false
		}
		current, _, ok = e.resolveOutboundMeshPlan(pr.nodeKey)
	}
	return ok && current.nextHop == path.mesh.nextHop && current.endpoint.Proto == path.ep.Proto && current.strictReturn == path.mesh.strictReturn && slices.Equal(current.remaining, path.mesh.remaining)
}

func (e *Engine) sendLocalDataOnPath(pr *peerRuntime, wire [][]byte, flows []uint64, path localDataPath) {
	if path.fallback {
		e.sendFallback(pr, wire, path.decision, path.sameProtocol)
		return
	}
	if plan := path.mesh; plan != nil {
		selected := *plan
		selected.proto = path.ep.Proto
		send := wire
		var tooBig [][]byte
		if path.ordinary {
			send, tooBig = e.partitionWireBatchForMTU(pr, wire, pathDecisionPeerMesh, types.Endpoint{})
		}
		sent, err := e.sendViaPeerMeshPlan(pr.nodeKey, selected, send)
		if path.reverse.hasMesh() {
			if err == nil || sent == len(wire) {
				return
			}
			if len(flows) > 0 {
				flows = flows[sent:]
			}
			e.retryLocalReverse(pr, wire[sent:], flows, path.reverse)
		} else if !plan.strictReturn && e.pinnedPeerRelay(pr.nodeKey).IsZero() && e.isRunning() && e.relayCli.canRelayData() {
			remaining := append(send[sent:], tooBig...)
			if len(remaining) > 0 {
				_, _ = e.relayCli.SendBatch(pr.nodeKey, remaining)
				e.triggerCoordinatedHolePunch(pr)
			}
		}
		return
	}
	if path.ordinary && path.ep.Proto == types.ProtoTCP && len(flows) > 0 && !e.hub.HasPeerLane(path.ep, pr.nodeKey, 0) {
		now := time.Now()
		if e.sendTCPFlowBatch(pr, path.ep, wire, flows, now, pr.tcpFlows.observe(flows, now)) {
			return
		}
	}
	e.sendWireBatchOnPath(context.Background(), pr, wire, path.decision, path.ep, path.sameProtocol)
}

func (e *Engine) retryLocalReverse(pr *peerRuntime, wire [][]byte, flows []uint64, reverse returnRoute) {
	if reverse.strict {
		e.probeReturnFirstHop(reverse.meshHops[0])
		return
	}
	e.sendLocalDataOnPath(pr, wire, flows, e.ordinaryDataRoute(pr))
}
