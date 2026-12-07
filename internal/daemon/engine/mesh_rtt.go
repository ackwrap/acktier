package engine

import (
	"context"
	"slices"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/mesh"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	meshProbeInterval     = 5 * time.Second
	meshProbeTimeout      = 2 * time.Second
	meshProbeWorkers      = 4
	meshProbeTTL          = 15 * time.Second
	meshRTTSampleTTL      = 45 * time.Second
	idleMeshProbeInterval = time.Minute
)

type meshRTTPath struct {
	firstEndpoint types.Endpoint
	hops          [mesh.MaxMeshHops]types.PeerRouteHop
	sourceRouted  bool
}

type meshRTTProbe struct {
	id     uint64
	path   meshRTTPath
	sentAt time.Time
}

type meshRTTSample struct {
	path       meshRTTPath
	sentAt     time.Time
	receivedAt time.Time
	micros     int64
}

func (e *Engine) meshRTTPathForPlan(plan outboundMeshPlan) meshRTTPath {
	path := meshRTTPath{firstEndpoint: plan.endpoint, sourceRouted: len(plan.remaining) != 0}
	path.firstEndpoint.IsLAN = false
	for i, key := range plan.route.Hops {
		proto := plan.endpoint.Proto
		if i > 0 {
			proto = e.meshRouter.LinkProtocol(plan.route.Hops[i-1], key)
			if i-1 < len(plan.remaining) && plan.remaining[i-1].Proto != "" {
				proto = plan.remaining[i-1].Proto
			}
		}
		path.hops[i] = types.PeerRouteHop{Target: key, Proto: proto}
	}
	return path
}

func (e *Engine) meshPlanForRoute(peer types.PublicKey, rt mesh.Route) (outboundMeshPlan, bool) {
	plan, _, ok := e.resolveOutboundMeshPlan(peer)
	return plan, ok && slices.Equal(plan.route.Hops, rt.Hops)
}

func (e *Engine) measuredMeshRTTMillis(pr *peerRuntime, rt mesh.Route) float64 {
	plan, ok := e.meshPlanForRoute(pr.nodeKey, rt)
	if !ok {
		return 0
	}
	path := e.meshRTTPathForPlan(plan)
	pr.mu.RLock()
	defer pr.mu.RUnlock()
	sample := pr.lastMeshRTT
	ttl := meshRTTSampleTTL
	if time.Since(pr.lastTrafficAt) >= idlePeerAfter && sample.sentAt.Equal(pr.lastMeshProbeAt) {
		ttl = idleMeshProbeInterval + meshProbeInterval
	}
	if sample.path != path || time.Since(sample.receivedAt) > ttl {
		return 0
	}
	return float64(sample.micros) / 1000
}

func (e *Engine) recordPeerMeshRTT(pr *peerRuntime, probe meshRTTProbe) {
	now := time.Now()
	rtt := now.Sub(probe.sentAt)
	if rtt < 0 || rtt > meshProbeTTL {
		return
	}
	mode, _, rt, _ := e.peekPathDecision(pr, pr.nodeKey)
	if mode != pathDecisionPeerMesh {
		return
	}
	plan, ok := e.meshPlanForRoute(pr.nodeKey, rt)
	if !ok || probe.path != e.meshRTTPathForPlan(plan) {
		return
	}
	pr.mu.Lock()
	defer pr.mu.Unlock()
	previous := pr.lastMeshRTT
	if !probe.sentAt.After(previous.sentAt) {
		return
	}
	micros := max(rtt.Microseconds(), 50)
	if previous.path == probe.path && now.Sub(previous.receivedAt) <= meshRTTSampleTTL {
		micros = (previous.micros*3 + micros) / 4
	}
	pr.lastMeshRTT = meshRTTSample{path: probe.path, sentAt: probe.sentAt, receivedAt: now, micros: micros}
}

func (pr *peerRuntime) takeMeshProbe(id uint64) (meshRTTProbe, bool) {
	if id == 0 {
		return meshRTTProbe{}, false
	}
	pr.mu.Lock()
	defer pr.mu.Unlock()
	probe := pr.pendingMeshProbe
	if probe.id != id {
		return meshRTTProbe{}, false
	}
	pr.pendingMeshProbe = meshRTTProbe{}
	return probe, true
}

func (e *Engine) setMeshPingProbe(id uint64, probe *meshRTTProbe) {
	e.pingMu.Lock()
	defer e.pingMu.Unlock()
	if waiter, ok := e.pingWaiters[id]; ok {
		waiter.meshProbe = probe
		e.pingWaiters[id] = waiter
	}
}

// Use a separate, bounded set of workers: a stalled data-plane send must not
// hold up a heartbeat or create a goroutine for every peer on every status poll.
func (e *Engine) meshRTTProbeLoop(ctx context.Context) {
	ticker := time.NewTicker(meshProbeInterval)
	defer ticker.Stop()
	jobs := make(chan *peerRuntime)
	defer close(jobs)
	for range meshProbeWorkers {
		go func() {
			for pr := range jobs {
				e.probePeerMeshRTT(ctx, pr)
			}
		}()
	}
	for ctx.Err() == nil {
		e.mu.RLock()
		exitPeer := e.exitNodePeer
		peers := make([]*peerRuntime, 0, len(e.peersByKey))
		for _, pr := range e.peersByKey {
			pr.mu.RLock()
			online := pr.meta.Online
			pr.mu.RUnlock()
			if online || pr == exitPeer || !e.pinnedPeerRelay(pr.nodeKey).IsZero() {
				peers = append(peers, pr)
			} else if _, ok := e.meshRouter.LookupRelay(pr.nodeKey); ok {
				peers = append(peers, pr)
			}
		}
		e.mu.RUnlock()
		for _, pr := range peers {
			select {
			case <-ctx.Done():
				return
			case jobs <- pr:
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-e.meshProbeTrigger:
		}
	}
}

func (e *Engine) probePeerMeshRTT(ctx context.Context, pr *peerRuntime) {
	peer := pr.nodeKey
	if ctx.Err() != nil || !e.isRunning() || e.getPeerRuntime(peer) != pr {
		return
	}
	mode, _, rt, _ := e.peekPathDecision(pr, peer)
	if mode != pathDecisionPeerMesh {
		return
	}
	plan, ok := e.meshPlanForRoute(peer, rt)
	if !ok {
		return
	}

	probe := meshRTTProbe{id: cryptoRandUint64(), path: e.meshRTTPathForPlan(plan), sentAt: time.Now()}
	pr.mu.Lock()
	interval := meshProbeInterval
	if probe.sentAt.Sub(pr.lastTrafficAt) >= idlePeerAfter && pr.lastMeshRTT.path == probe.path &&
		pr.lastMeshRTT.sentAt.Equal(pr.lastMeshProbeAt) && !pr.lastMeshProbeAt.IsZero() {
		interval = idleMeshProbeInterval
	}
	if probe.sentAt.Sub(pr.lastMeshProbeAt) < interval || !pr.outboundProbeWindow.allow(probe.sentAt, false) {
		pr.mu.Unlock()
		return
	}
	pr.lastMeshProbeAt = probe.sentAt
	pr.pendingMeshProbe = probe
	pr.mu.Unlock()

	pkt, err := e.buildAuthProbe(protocol.PacketPing, peer, probe.id, probe.sentAt.UnixNano(), peerDiagnosticRequest)
	if err == nil {
		sctx, cancel := context.WithTimeout(ctx, meshProbeTimeout)
		_, err = e.sendMeshHopAt(sctx, plan.nextHop, plan.endpoint, e.outboundMeshFrame(plan, pkt))
		cancel()
	}
	if err != nil {
		pr.takeMeshProbe(probe.id)
	}
}

// This estimate is for the mesh diagnostics table. Peer status only publishes
// authenticated end-to-end samples; neither a routing penalty nor another
// carrier's measurement is a substitute for a missing hop sample.
func (e *Engine) meshRouteRTTMillis(rt mesh.Route) float64 {
	var total float64
	cfg := e.configuredPeerRoute(rt.Destination)
	for i, hop := range rt.Hops {
		var proto types.TransportProto
		if i < len(cfg) && cfg[i].Target == hop {
			proto = cfg[i].Proto
		}
		var hopRTT float64
		if i == 0 {
			if ep, ok := e.meshHopEndpointWithProto(hop, proto); ok {
				if q, ok := e.selector.EndpointQuality(hop, ep); ok {
					hopRTT = q.ObservedRTTMillis
				}
			}
		} else {
			hopRTT, _ = e.meshRouter.LinkRTT(rt.Hops[i-1], hop, proto)
		}
		if hopRTT <= 0 {
			return 0
		}
		total += hopRTT
	}
	return total
}
