package engine

import (
	"net/netip"
	"sync"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/flowtrack"
	"github.com/ackwrap/acktier/internal/daemon/mesh"
	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

type returnRoute struct {
	direct   types.Endpoint
	meshLen  uint8
	strict   bool
	meshHops [mesh.MaxMeshHops]types.PeerRouteHop
}

func directReturnRoute(ep types.Endpoint) returnRoute {
	if ep.Proto == "" {
		return returnRoute{}
	}
	return returnRoute{direct: ep}
}

func meshReturnRoute(src, prev types.PublicKey, prevProto types.TransportProto, trail []protocol.MeshRouteHop, strict bool) returnRoute {
	if prev.IsZero() || prev == src || prevProto == "" {
		return returnRoute{}
	}
	var out returnRoute
	out.strict = strict
	out.meshHops[0] = types.PeerRouteHop{Target: prev, Proto: prevProto}
	n := 1
	for _, h := range trail {
		if n >= mesh.MaxMeshHops {
			return returnRoute{}
		}
		target := h.Peer
		if target.IsZero() {
			target = src
		}
		out.meshHops[n] = types.PeerRouteHop{Target: target, Proto: h.Proto}
		n++
		if target == src {
			break
		}
	}
	out.meshLen = uint8(n)
	return out
}

func (r returnRoute) hasDirect() bool { return r.direct.Proto != "" }
func (r returnRoute) hasMesh() bool   { return r.meshLen > 0 }
func (r returnRoute) active() bool    { return r.direct.Proto != "" || r.meshLen > 0 }

type returnFlowKey struct {
	peer              *peerRuntime
	local, remote     netip.Addr
	localID, remoteID uint16
	proto             uint8
}

type returnFlowPath struct {
	initiated bool
	route     returnRoute
}

type returnPathTable struct {
	mu    sync.RWMutex
	flows flowtrack.Table[returnFlowKey, returnFlowPath]
}

func (t *returnPathTable) reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.flows.Reset()
}

func returnKey(peer *peerRuntime, pkt pktutil.ParsedPacket, inbound bool) (returnFlowKey, bool) {
	key := returnFlowKey{
		peer: peer, proto: pkt.Proto,
		local: pkt.SrcIP, remote: pkt.DstIP,
		localID: pkt.SrcPort, remoteID: pkt.DstPort,
	}
	if inbound {
		key.local, key.remote = key.remote, key.local
		key.localID, key.remoteID = key.remoteID, key.localID
	}
	switch pkt.Proto {
	case pktutil.ProtoTCP, pktutil.ProtoUDP, pktutil.ProtoGRE:
		return key, true
	case pktutil.ProtoICMPv4, pktutil.ProtoICMPv6:
		key.localID, key.remoteID = pkt.ICMPID, pkt.ICMPSeq
		return key, inbound && pkt.IsEchoRequest() || !inbound && pkt.IsEchoReply()
	default:
		return key, false
	}
}

// Observe only accepted inbound traffic. The initiating side keeps using its
// selector, so a healthy but slower return path cannot freeze its choice.
func (t *returnPathTable) observe(peer *peerRuntime, pkt pktutil.ParsedPacket, route returnRoute) {
	key, ok := returnKey(peer, pkt, true)
	if !ok {
		return
	}
	now := time.Now()
	t.mu.RLock()
	cached, hit, refresh := t.flows.LookupFast(key, now, true)
	t.mu.RUnlock()
	if hit && !refresh && (cached.initiated && !route.strict || !cached.initiated && cached.route == route) {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if old, ok := t.flows.Lookup(key, now, true); ok {
		if old.initiated && !route.strict {
			return
		}
		if !old.initiated && old.route == route {
			return
		}
	}
	t.flows.Record(key, returnFlowPath{route: route}, now, flowtrack.IdleTimeout(key.proto))
}

func (t *returnPathTable) outbound(peer *peerRuntime, pkt pktutil.ParsedPacket) returnRoute {
	key, ok := returnKey(peer, pkt, false)
	if !ok {
		if quoted, quotedOK := pkt.ICMPErrorQuote(); quotedOK {
			key, ok = returnKey(peer, quoted, true)
		}
	}
	if !ok {
		return returnRoute{}
	}
	now := time.Now()
	fresh := pkt.Proto == pktutil.ProtoTCP && pkt.TCPFlags&(pktutil.TCPFlagSYN|pktutil.TCPFlagACK) == pktutil.TCPFlagSYN
	if !fresh {
		t.mu.RLock()
		cached, hit, refresh := t.flows.LookupFast(key, now, true)
		t.mu.RUnlock()
		if hit && !refresh {
			return cached.route
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	path, found := t.flows.Lookup(key, now, true)
	if fresh {
		// A fresh outgoing connect can reuse an old incoming TCP tuple.
		found = false
	}
	if found {
		return path.route
	}
	switch pkt.Proto {
	case pktutil.ProtoTCP, pktutil.ProtoUDP, pktutil.ProtoGRE:
		t.flows.Record(key, returnFlowPath{initiated: true}, now, flowtrack.IdleTimeout(key.proto))
	}
	return returnRoute{}
}

// A direct reply uses a verified endpoint of the received transport. Never
// dial an address learned solely from an inbound data packet.
func (e *Engine) returnEndpoint(pr *peerRuntime, observed types.Endpoint) types.Endpoint {
	if p := e.manualPeerTransport(pr.nodeKey); p != "" && observed.Proto != p {
		return types.Endpoint{}
	}
	if observed.Proto == "" || (e.disableUDP && observed.Proto.UsesUDP()) || !e.hub.HasProto(observed.Proto) {
		return types.Endpoint{}
	}
	if q, ok := e.selector.EndpointQuality(pr.nodeKey, observed); ok {
		return q.Endpoint
	}
	if q, ok := e.selector.BestQualityForProto(pr.nodeKey, observed.Proto); ok {
		return q.Endpoint
	}
	return types.Endpoint{}
}

func (e *Engine) hasLocalOutboundOverride(peer types.PublicKey) bool {
	return !e.pinnedPeerRelay(peer).IsZero() || e.peerDirectOnly(peer) || e.manualPeerTransport(peer) != ""
}

func (e *Engine) probeReturnFirstHop(hop types.PeerRouteHop) {
	if hop.Target.IsZero() {
		return
	}
	if hop.Proto != "" {
		e.probePeerProtoCandidates(hop.Target, hop.Proto)
		return
	}
	e.probePeerCandidates(hop.Target, e.selector.AllCandidates(hop.Target), true)
}

// resolveReturnMeshPlan validates an observed inbound mesh path and builds a
// symmetric reverse source-routed plan preserving each hop's transport protocol.
func (e *Engine) resolveReturnMeshPlan(dstPeer types.PublicKey, reply returnRoute) (outboundMeshPlan, bool) {
	n := int(reply.meshLen)
	if n <= 0 || n > mesh.MaxMeshHops {
		return outboundMeshPlan{}, false
	}
	if e.hasLocalOutboundOverride(dstPeer) {
		return outboundMeshPlan{}, false
	}
	selfKey := e.cryptoMgr.LocalPublicKey()
	seen := make(map[types.PublicKey]bool, n+1)
	seen[selfKey] = true

	hops := reply.meshHops[:n]
	for i, hop := range hops {
		if hop.Target.IsZero() || seen[hop.Target] {
			return outboundMeshPlan{}, false
		}
		seen[hop.Target] = true
		if hop.Target == dstPeer {
			if i == 0 || i != n-1 {
				return outboundMeshPlan{}, false
			}
			continue
		}
		pr := e.getPeerRuntime(hop.Target)
		if pr == nil {
			return outboundMeshPlan{}, false
		}
		pr.mu.RLock()
		canRelay := pr.meta.Online && pr.meta.CanRelay
		hasSR := pr.meta.MeshSourceRoute
		pr.mu.RUnlock()
		if !canRelay || (i+1 < n && !hasSR) {
			return outboundMeshPlan{}, false
		}
	}

	first := hops[0]
	if firstPR := e.getPeerRuntime(first.Target); firstPR != nil {
		e.wakeSleepingPeer(firstPR)
	}
	ep, ok := e.usableMeshHopEndpoint(first.Target, first.Proto)
	if !ok {
		e.probeReturnFirstHop(first)
		return outboundMeshPlan{}, false
	}
	plan := outboundMeshPlan{
		nextHop:  first.Target,
		proto:    first.Proto,
		endpoint: ep,
		route:    mesh.Route{Destination: dstPeer, NextHop: first.Target},
	}
	if n > 1 {
		plan.remaining = make([]protocol.MeshRouteHop, n-1)
		for i, hop := range hops[1:] {
			peer := hop.Target
			if peer == dstPeer {
				peer = types.PublicKey{}
			}
			plan.remaining[i] = protocol.MeshRouteHop{Peer: peer, Proto: hop.Proto}
		}
	}
	return plan, true
}

func (e *Engine) sendDataBatch(pr *peerRuntime, wire [][]byte, flows []uint64, reply returnRoute) {
	if len(wire) == 0 {
		return
	}
	path, ok := e.localDataRoute(pr, reply)
	if !ok {
		return
	}
	// Only a verified direct UDP write can run inline. All other routes
	// can dial or wait on a shared stream, including the center relay.
	if path.mesh != nil || path.decision != pathDecisionDirect || path.ep.Proto != types.ProtoUDP {
		e.enqueueLocalStreamFrames(pr, wire, flows, path)
	} else {
		e.sendLocalDataOnPath(pr, wire, flows, path)
	}
}

// Resolve the effective send plan once, including wake paths and local overrides.
// A non-strict reverse mesh is a preferred attempt with ordinary routing fallback.
func (e *Engine) localDataRoute(pr *peerRuntime, reply returnRoute) (localDataPath, bool) {
	if reply.hasMesh() && reply.strict && !e.hasLocalOutboundOverride(pr.nodeKey) {
		if plan, ok := e.resolveReturnMeshPlan(pr.nodeKey, reply); ok {
			return localDataPath{ep: plan.endpoint, mesh: &plan, reverse: reply}, true
		}
		e.probeReturnFirstHop(reply.meshHops[0])
		return localDataPath{}, false
	}
	woke := e.wakePayloadPaths(pr)
	if (woke || pr.wakePath.Load() != nil) && e.pinnedPeerRelay(pr.nodeKey).IsZero() {
		if _, live := e.directPathQuality(pr, pr.nodeKey); !live {
			locked := e.fixedPeerTransport(pr)
			ep, pending := e.pendingWakeEndpoint(pr, locked)
			_, meshAvailable := e.meshRouter.LookupRelay(pr.nodeKey)
			if (pending || !meshAvailable) && !e.peerDirectOnly(pr.nodeKey) && locked == "" && e.relayCli.canRelayData() {
				return localDataPath{decision: pathDecisionCenterRelay}, true
			}
			if pending {
				return localDataPath{decision: pathDecisionDirect, ep: ep}, true
			}
		}
	}
	if !reply.active() || !e.pinnedPeerRelay(pr.nodeKey).IsZero() {
		return e.ordinaryDataRoute(pr), true
	}
	if reply.hasMesh() {
		if plan, ok := e.resolveReturnMeshPlan(pr.nodeKey, reply); ok {
			return localDataPath{ep: plan.endpoint, mesh: &plan, reverse: reply}, true
		}
		return e.ordinaryDataRoute(pr), true
	}
	if ep := e.returnEndpoint(pr, reply.direct); ep.Proto != "" {
		return localDataPath{decision: pathDecisionDirect, ep: ep, sameProtocol: true}, true
	}
	return localDataPath{}, false
}
