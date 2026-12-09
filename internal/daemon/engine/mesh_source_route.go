package engine

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/mesh"
	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

// PeerRelayHopStatus reports one hop of a locally configured source-routed relay chain.
type PeerRelayHopStatus struct {
	Peer     string `json:"peer"`
	Name     string `json:"name,omitempty"`
	Protocol string `json:"protocol,omitempty"` // "auto" | "udp" | "tcp" | "hy2" | "anytls"
}

func normalizeHopProto(raw types.TransportProto) (types.TransportProto, error) {
	p := types.TransportProto(strings.ToLower(strings.TrimSpace(string(raw))))
	if p == "" || p == peerTransportAuto {
		return "", nil
	}
	if !p.Valid() {
		return "", fmt.Errorf("invalid hop protocol %q; use auto, udp, tcp, hy2, or anytls", raw)
	}
	return p, nil
}

func parseViaSpecs(via string) ([]types.PeerRelayHopSpec, error) {
	via = strings.TrimSpace(via)
	if via == "" || strings.EqualFold(via, "auto") {
		return nil, nil
	}
	parts := strings.Split(via, ",")
	specs := make([]types.PeerRelayHopSpec, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		peerRef, protoPart, hasProto := strings.Cut(part, "@")
		peerRef = strings.TrimSpace(peerRef)
		if peerRef == "" {
			return nil, errors.New("hop peer cannot be empty")
		}
		var proto types.TransportProto
		if hasProto {
			p, err := normalizeHopProto(types.TransportProto(protoPart))
			if err != nil {
				return nil, err
			}
			proto = p
		}
		specs = append(specs, types.PeerRelayHopSpec{Peer: peerRef, Protocol: proto})
	}
	return specs, nil
}

func (e *Engine) loadPeerRelayState(savedRelays map[string]types.PublicKey, savedRoutes map[string][]types.PeerRouteHop) {
	routes := make(map[types.PublicKey][]types.PeerRouteHop, max(len(savedRelays), len(savedRoutes)))

	for targetStr, relay := range savedRelays {
		key, err := types.ParsePublicKey(targetStr)
		if err != nil || key.IsZero() || relay.IsZero() || key == relay {
			continue
		}
		routes[key] = []types.PeerRouteHop{{Target: relay}}
	}
	for targetStr, chain := range savedRoutes {
		key, err := types.ParsePublicKey(targetStr)
		if err != nil || key.IsZero() || len(chain) == 0 {
			continue
		}
		cleaned := make([]types.PeerRouteHop, 0, len(chain))
		valid := true
		for _, hop := range chain {
			p, pErr := normalizeHopProto(hop.Proto)
			if pErr != nil || hop.Target.IsZero() {
				valid = false
				break
			}
			cleaned = append(cleaned, types.PeerRouteHop{Target: hop.Target, Proto: p})
		}
		if !valid || len(cleaned) == 0 || cleaned[0].Target == key || len(cleaned) > mesh.MaxMeshHops {
			continue
		}
		routes[key] = cleaned
	}

	e.peerRoutes.Store(&routes)
}

func (e *Engine) configuredPeerRoute(target types.PublicKey) []types.PeerRouteHop {
	if routes := e.peerRoutes.Load(); routes != nil {
		return (*routes)[target]
	}
	return nil
}

// Only nodes that will receive a frame with remaining hop instructions need
// source-route support. The destination and a legacy first-hop pin do not.
func (e *Engine) relayWithoutSourceRoute(chain []types.PeerRouteHop) types.PublicKey {
	for i := 0; i+1 < len(chain); i++ {
		if !e.meshRouter.SupportsSourceRoute(chain[i].Target) {
			return chain[i].Target
		}
	}
	return types.PublicKey{}
}

// SetPeerRelayPath configures either automatic routing ("auto") or a source-controlled
// single-hop / multi-hop relay chain with optional per-hop transport protocols.
func (e *Engine) SetPeerRelayPath(target, via string, specs []types.PeerRelayHopSpec) error {
	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	if !e.isRunning() {
		return errors.New("node must be authorized to select a peer relay")
	}
	peer, err := e.resolvePeer(strings.ToLower(strings.TrimSpace(target)))
	if err != nil {
		return err
	}

	if len(specs) == 0 {
		specs, err = parseViaSpecs(via)
		if err != nil {
			return err
		}
	}

	var chain []types.PeerRouteHop
	if len(specs) > 0 && !(len(specs) == 1 && strings.EqualFold(strings.TrimSpace(specs[0].Peer), "auto")) {
		if e.peerDirectOnly(peer.nodeKey) || e.manualPeerTransport(peer.nodeKey) != "" {
			return errors.New("set the destination link transport to auto before selecting a relay")
		}
		selfKey := e.cryptoMgr.LocalPublicKey()
		seen := make(map[types.PublicKey]bool, len(specs)+1)
		seen[selfKey] = true

		for i, spec := range specs {
			hopPR, rErr := e.resolvePeer(strings.ToLower(strings.TrimSpace(spec.Peer)))
			if rErr != nil {
				return rErr
			}
			proto, pErr := normalizeHopProto(spec.Protocol)
			if pErr != nil {
				return pErr
			}
			if hopPR.nodeKey == selfKey || seen[hopPR.nodeKey] {
				return errors.New("relay path must not contain duplicate nodes or loops")
			}
			seen[hopPR.nodeKey] = true

			isFinalDest := hopPR.nodeKey == peer.nodeKey
			if isFinalDest {
				if i == 0 {
					return errors.New("the relay must differ from the destination")
				}
				if i != len(specs)-1 {
					return errors.New("destination peer can only appear as the final hop")
				}
			} else {
				hopPR.mu.RLock()
				available := hopPR.meta.Online && hopPR.meta.CanRelay
				hopPR.mu.RUnlock()
				if !available {
					return errors.New("the selected peer is offline or has not enabled relaying")
				}
			}
			if i == 0 && proto != "" {
				if !e.hub.HasProto(proto) || (e.disableUDP && proto.UsesUDP()) {
					return fmt.Errorf("peer transport %q is not enabled on this node", proto)
				}
				if locked := e.manualPeerTransport(hopPR.nodeKey); locked != "" && locked != proto {
					return fmt.Errorf("first-hop peer already locks direct transport to %q", locked)
				}
			}
			chain = append(chain, types.PeerRouteHop{Target: hopPR.nodeKey, Proto: proto})
		}

		hasFinalDest := chain[len(chain)-1].Target == peer.nodeKey
		// When only 1 transit hop is chosen and the final hop's protocol is "auto", keep tail discovery automatic
		// so 3-hop paths (A -> B -> D -> C) still work seamlessly unless the user pinned B -> C's protocol or >1 relays.
		if hasFinalDest && len(chain) == 2 && chain[1].Proto == "" {
			chain = chain[:1]
		} else if !hasFinalDest && len(chain) > 1 {
			chain = append(chain, types.PeerRouteHop{Target: peer.nodeKey})
		}
		if len(chain) > mesh.MaxMeshHops || (!hasFinalDest && len(chain) >= mesh.MaxMeshHops) {
			return fmt.Errorf("relay path exceeds maximum %d hops", mesh.MaxMeshHops)
		}
		if relay := e.relayWithoutSourceRoute(chain); !relay.IsZero() {
			return fmt.Errorf("relay %s has not advertised source-route support", relay.ShortString())
		}
	}

	cur := e.stateMgr.Get()
	relays := cur.PeerRelays
	routes := cur.PeerRoutes
	targetKeyStr := peer.nodeKey.String()
	if len(chain) == 0 {
		delete(relays, targetKeyStr)
		delete(routes, targetKeyStr)
	} else {
		if relays == nil {
			relays = make(map[string]types.PublicKey)
		}
		if routes == nil {
			routes = make(map[string][]types.PeerRouteHop)
		}
		relays[targetKeyStr] = chain[0].Target
		routes[targetKeyStr] = chain
	}
	if err := e.stateMgr.SetPeerRelayState(relays, routes); err != nil {
		return err
	}
	peer.resetAutoPathState()
	e.loadPeerRelayState(relays, routes)
	if len(chain) > 0 {
		e.selector.ResetPeerProofs(peer.nodeKey)
		peer.wakePath.Store(nil)
		peer.mu.Lock()
		peer.reportedPrimary = transport.PathQuality{}
		peer.lastMaintenancePath = types.Endpoint{}
		peer.mu.Unlock()
		if chain[0].Proto != "" {
			e.probePeerProtoCandidates(chain[0].Target, chain[0].Proto)
		}
	} else {
		e.selector.ResetCandidateRetries(peer.nodeKey)
		e.probeAfterPathLoss(peer.nodeKey)
		e.triggerCoordinatedHolePunch(peer)
	}
	e.recomputeMeshRoutes()
	e.requestImmediateHeartbeat()
	peer.mu.Lock()
	peer.meshSchedule = meshProbeSchedule{}
	peer.pendingMeshProbe = meshRTTProbe{}
	peer.lastMeshRTT = meshRTTSample{}
	peer.mu.Unlock()
	e.wakeMeshRTT()
	return nil
}

func (e *Engine) probePeerProtoCandidates(peerKey types.PublicKey, proto types.TransportProto) {
	if !proto.Valid() || !e.isRunning() || !e.hub.HasProto(proto) || (e.disableUDP && proto.UsesUDP()) {
		return
	}
	pr := e.getPeerRuntime(peerKey)
	if pr == nil {
		return
	}
	now := time.Now().UnixNano()
	prev := pr.lastProtoProbeNano.Load()
	if prev != 0 && now-prev < int64(time.Second) {
		return
	}
	if !pr.lastProtoProbeNano.CompareAndSwap(prev, now) {
		return
	}
	var matching []types.Endpoint
	for _, ep := range e.selector.AllCandidates(peerKey) {
		if ep.Proto == proto {
			matching = append(matching, ep)
		}
	}
	if len(matching) > 0 {
		e.probePeerCandidates(peerKey, matching, true)
	}
}

func (e *Engine) meshHopEndpointWithProto(key types.PublicKey, requested types.TransportProto) (types.Endpoint, bool) {
	if requested == "" {
		return e.meshHopEndpoint(key)
	}
	if !requested.Valid() || !e.hub.HasProto(requested) || (e.disableUDP && requested.UsesUDP()) {
		return types.Endpoint{}, false
	}
	if manual := e.manualPeerTransport(key); manual != "" && manual != requested {
		return types.Endpoint{}, false
	}
	q, ok := e.selector.BestQualityForProto(key, requested)
	return q.Endpoint, ok
}

func (e *Engine) usableMeshHopEndpoint(peer types.PublicKey, proto types.TransportProto) (types.Endpoint, bool) {
	if ep, live := e.meshHopEndpointWithProto(peer, proto); live {
		return ep, true
	}
	if pr := e.getPeerRuntime(peer); pr != nil {
		return e.pendingWakeEndpoint(pr, proto)
	}
	return types.Endpoint{}, false
}

func (e *Engine) relayEndpointUsable(next types.PublicKey, ep types.Endpoint, forcedProto types.TransportProto) bool {
	if (forcedProto != "" && ep.Proto != forcedProto) || !e.allowPeerTransport(next, ep, sourceDirect) {
		return false
	}
	if e.selector.HasVerifiedEndpoint(next, ep) {
		return true
	}
	if pr := e.getPeerRuntime(next); pr != nil {
		wake, ok := e.pendingWakeEndpoint(pr, forcedProto)
		return ok && wake == ep
	}
	return false
}

// The frame's routing constraints must be checked before calling this. A
// sleeping next hop has no live endpoint by design; waiting for one before
// waking it would strand the payload that should trigger its discovery.
func (e *Engine) transitHopEndpoint(peer types.PublicKey, proto types.TransportProto, inner []byte) (types.Endpoint, bool) {
	kind, _, _, _ := protocol.ParseHeader(inner)
	var pr *peerRuntime
	switch kind {
	case protocol.PacketData, protocol.PacketHandshakeInit, protocol.PacketHandshakeAck:
		pr = e.getPeerRuntime(peer)
		if pr != nil {
			e.wakeSleepingPeer(pr)
		}
	}
	ep, ok := e.meshHopEndpointWithProto(peer, proto)
	if !ok && pr != nil {
		ep, ok = e.pendingWakeEndpoint(pr, proto)
	}
	if ok && pr != nil && kind == protocol.PacketData {
		pr.lastTransitNano.Store(time.Now().UnixNano())
	}
	return ep, ok
}

type outboundMeshPlan struct {
	nextHop      types.PublicKey
	proto        types.TransportProto
	endpoint     types.Endpoint
	remaining    []protocol.MeshRouteHop
	route        mesh.Route
	strictReturn bool
}

// resolveOutboundMeshPlan checks the usable first hop and the advertised
// capability and protocol of each explicitly configured downstream hop.
func (e *Engine) resolveOutboundMeshPlan(dstPeer types.PublicKey) (outboundMeshPlan, string, bool) {
	cfg := e.configuredPeerRoute(dstPeer)
	if len(cfg) == 0 {
		rt, ok := e.meshRouter.LookupRelay(dstPeer)
		if !ok {
			return outboundMeshPlan{}, "", false
		}
		ep, ok := e.usableMeshHopEndpoint(rt.NextHop, "")
		return outboundMeshPlan{nextHop: rt.NextHop, endpoint: ep, route: rt}, "", ok
	}

	first := cfg[0]
	rt, ok := e.meshRouter.LookupVia(dstPeer, first.Target)
	if !ok || !e.relayWithoutSourceRoute(cfg).IsZero() {
		return outboundMeshPlan{}, "unavailable-peer-relay", false
	}
	ep, ok := e.meshHopEndpointWithProto(first.Target, first.Proto)
	if !ok {
		if first.Proto != "" {
			return outboundMeshPlan{}, "unavailable-" + string(first.Proto), false
		}
		return outboundMeshPlan{}, "unavailable-peer-relay", false
	}

	plan := outboundMeshPlan{nextHop: first.Target, proto: first.Proto, endpoint: ep, route: rt, strictReturn: true}
	if len(cfg) == 1 {
		return plan, "", true
	}
	// A route change may be in flight while the router still has the previous snapshot.
	if len(rt.Hops) != len(cfg) {
		return outboundMeshPlan{}, "unavailable-peer-relay", false
	}
	for i, hop := range cfg[1:] {
		previous := cfg[i].Target
		if rt.Hops[i+1] != hop.Target {
			return outboundMeshPlan{}, "unavailable-peer-relay", false
		}
		if !e.meshRouter.HasLinkProtocol(previous, hop.Target, hop.Proto) {
			if hop.Proto != "" {
				return outboundMeshPlan{}, "unavailable-" + string(hop.Proto), false
			}
			return outboundMeshPlan{}, "unavailable-peer-relay", false
		}
	}
	plan.remaining = make([]protocol.MeshRouteHop, len(cfg)-1)
	for i, hop := range cfg[1:] {
		peer := hop.Target
		if peer == dstPeer {
			peer = types.PublicKey{}
		}
		plan.remaining[i] = protocol.MeshRouteHop{Peer: peer, Proto: hop.Proto}
	}
	return plan, "", true
}

// advanceMeshHop selects the outbound next hop, endpoint, and remaining source-route directives
// for an inbound transit frame whose TTL has already been decremented.
func (e *Engine) advanceMeshHop(frame protocol.MeshForward) (
	nextPeer types.PublicKey,
	ep types.Endpoint,
	remRoute []protocol.MeshRouteHop,
	forcedProto types.TransportProto,
	ok bool,
) {
	if len(frame.Route) == 0 {
		nextPeer, ep, ok = e.nextHopForMeshFrame(frame)
		return nextPeer, ep, nil, "", ok
	}

	hop := frame.Route[0]
	remRoute = frame.Route[1:]
	nextPeer = hop.Peer
	if nextPeer.IsZero() {
		nextPeer = frame.Target
	}
	localPub := e.cryptoMgr.LocalPublicKey()
	if nextPeer == localPub || nextPeer == frame.Source || nextPeer == frame.Previous {
		return types.PublicKey{}, types.Endpoint{}, nil, "", false
	}
	if len(remRoute) > 0 {
		if int(frame.TTL) <= len(remRoute) {
			return types.PublicKey{}, types.Endpoint{}, nil, "", false
		}
		pr := e.getPeerRuntime(nextPeer)
		if pr == nil {
			return types.PublicKey{}, types.Endpoint{}, nil, "", false
		}
		pr.mu.RLock()
		canRelay := pr.meta.Online && pr.meta.CanRelay && pr.meta.MeshSourceRoute
		pr.mu.RUnlock()
		if !canRelay {
			return types.PublicKey{}, types.Endpoint{}, nil, "", false
		}
	} else if nextPeer != frame.Target {
		return types.PublicKey{}, types.Endpoint{}, nil, "", false
	}

	ep, ok = e.transitHopEndpoint(nextPeer, hop.Proto, frame.Inner)
	if !ok {
		// Periodic mesh RTT or circuit setup must not restart probes for
		// a sleeping hop. Payload and session establishment wake it above.
		if pr := e.getPeerRuntime(nextPeer); pr != nil && !pr.sleeping.Load() {
			e.probePeerProtoCandidates(nextPeer, hop.Proto)
		}
		return types.PublicKey{}, types.Endpoint{}, nil, "", false
	}
	return nextPeer, ep, remRoute, hop.Proto, true
}

func (e *Engine) peerRelayHopStatuses(dst types.PublicKey, names map[types.PublicKey]string) []PeerRelayHopStatus {
	cfg := e.configuredPeerRoute(dst)
	if len(cfg) == 0 {
		return nil
	}
	labelFor := func(k types.PublicKey) string {
		if n := names[k]; n != "" {
			return n
		}
		return k.ShortString()
	}
	protoStr := func(p types.TransportProto) string {
		if p == "" {
			return "auto"
		}
		return string(p)
	}
	out := make([]PeerRelayHopStatus, 0, len(cfg)+1)
	for _, h := range cfg {
		out = append(out, PeerRelayHopStatus{
			Peer:     h.Target.String(),
			Name:     labelFor(h.Target),
			Protocol: protoStr(h.Proto),
		})
	}
	if cfg[len(cfg)-1].Target != dst {
		out = append(out, PeerRelayHopStatus{
			Peer:     dst.String(),
			Name:     labelFor(dst),
			Protocol: "auto",
		})
	}
	return out
}

func (e *Engine) meshPathHopsForPeer(dst types.PublicKey, self types.PeerNode, path []types.PublicKey, names map[types.PublicKey]string) []PeerPathHop {
	cfg := e.configuredPeerRoute(dst)
	localPorts := e.hub.LocalPorts()
	hops := make([]PeerPathHop, 0, len(path))
	previous, previousName := self.NodeKey, self.Name

	for index, key := range path {
		name := names[key]
		if name == "" {
			name = key.ShortString()
		}
		var cfgProto types.TransportProto
		hasCfgHop := false
		if len(cfg) > 0 {
			if index < len(cfg) && (cfg[index].Target == key || (index == len(path)-1 && cfg[len(cfg)-1].Target == dst && index == len(cfg)-1)) {
				cfgProto = cfg[index].Proto
				hasCfgHop = true
			} else if len(cfg) == 1 && index == 0 && cfg[0].Target == key {
				cfgProto = cfg[0].Proto
				hasCfgHop = true
			}
		}

		proto := e.meshRouter.LinkProtocol(previous, key)
		if index == 0 {
			if ep, ok := e.meshHopEndpointWithProto(key, cfgProto); ok {
				proto = ep.Proto
			}
		}
		if index > 0 && cfgProto != "" && e.meshRouter.HasLinkProtocol(previous, key, cfgProto) {
			proto = cfgProto
		}

		var avail []string
		if index == 0 {
			for _, tr := range types.PeerTransports() {
				if localPorts[tr] != "" && !(e.disableUDP && tr.UsesUDP()) {
					avail = append(avail, string(tr))
				}
			}
		} else {
			for _, tr := range e.meshRouter.LinkProtocols(previous, key) {
				avail = append(avail, string(tr))
			}
			slices.Sort(avail)
		}

		configuredStr := ""
		if hasCfgHop {
			if cfgProto == "" {
				configuredStr = "auto"
			} else {
				configuredStr = string(cfgProto)
			}
		}

		hops = append(hops, PeerPathHop{
			From:               previousName,
			FromKey:            previous.String(),
			To:                 name,
			ToKey:              key.String(),
			Protocol:           string(proto),
			ConfiguredProtocol: configuredStr,
			AvailableProtocols: avail,
		})
		previous, previousName = key, name
	}
	return hops
}
