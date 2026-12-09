package engine

import (
	"fmt"
	"strings"

	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	peerTransportAuto   types.TransportProto = "auto"
	peerTransportFirst  types.TransportProto = "first"
	peerTransportDirect types.TransportProto = "direct"
)

func (e *Engine) loadPeerTransports(saved map[string]types.TransportProto) {
	links := make(map[types.PublicKey]types.TransportProto, len(saved))
	for target, proto := range saved {
		if key, err := types.ParsePublicKey(target); err == nil && !key.IsZero() && (proto.Valid() || proto == peerTransportAuto || proto == peerTransportDirect) {
			links[key] = proto
		}
	}
	e.peerTransports.Store(&links)
}

func (e *Engine) peerDirectOnly(key types.PublicKey) bool {
	return e.configuredPeerTransport(key) == peerTransportDirect
}

func (e *Engine) configuredPeerTransport(key types.PublicKey) types.TransportProto {
	if links := e.peerTransports.Load(); links != nil {
		return (*links)[key]
	}
	return ""
}

func (e *Engine) manualPeerTransport(key types.PublicKey) types.TransportProto {
	if p := e.configuredPeerTransport(key); p.Valid() {
		return p
	}
	return ""
}

func (e *Engine) fixedPeerTransport(pr *peerRuntime) types.TransportProto {
	if pr == nil {
		return ""
	}
	if p := e.configuredPeerTransport(pr.nodeKey); p != "" {
		if p.Valid() {
			return p
		}
		return ""
	}
	if e.holdPeerTransport {
		if p := pr.firstTransport.Load(); p != nil {
			return *p
		}
	}
	return ""
}

func (e *Engine) rememberPeerTransport(pr *peerRuntime, p types.TransportProto) {
	if e.holdPeerTransport && e.configuredPeerTransport(pr.nodeKey) == "" && pr.firstTransport.Load() == nil && p.Valid() {
		pr.firstTransport.CompareAndSwap(nil, &p)
	}
}

func (e *Engine) peerTransportMode(key types.PublicKey) string {
	if p := e.configuredPeerTransport(key); p != "" {
		return string(p)
	}
	if e.holdPeerTransport {
		return string(peerTransportFirst)
	}
	return string(peerTransportAuto)
}

func (e *Engine) directPathQuality(pr *peerRuntime, key types.PublicKey) (transport.PathQuality, bool) {
	if p := e.fixedPeerTransport(pr); p != "" {
		if !e.hub.HasProto(p) || (e.disableUDP && p.UsesUDP()) {
			return transport.PathQuality{}, false
		}
		return e.selector.BestQualityForProto(key, p)
	}
	q, ok := e.selector.BestQuality(key)
	return q, ok && !(e.disableUDP && q.Endpoint.Proto.UsesUDP())
}

// SetPeerTransport restricts locally originated and received traffic for one
// peer to direct paths or a specific protocol. "auto" restores automatic routing.
// Endpoint verification and control-plane traffic are unchanged.
func (e *Engine) SetPeerTransport(target string, proto types.TransportProto) error {
	target = strings.ToLower(strings.TrimSpace(target))
	if target == "" {
		return fmt.Errorf("a peer is required to lock a link transport")
	}
	proto = types.TransportProto(strings.ToLower(strings.TrimSpace(string(proto))))
	isAuto := proto == peerTransportAuto
	isFirst := proto == peerTransportFirst && e.holdPeerTransport
	isDirect := proto == peerTransportDirect
	if !isAuto && !isFirst && !isDirect && !proto.Valid() {
		return fmt.Errorf("invalid peer transport %q; use auto, direct, udp, tcp, hy2, or anytls", proto)
	}
	if proto.Valid() && (!e.hub.HasProto(proto) || (e.disableUDP && proto.UsesUDP())) {
		return fmt.Errorf("peer transport %q is not enabled on this node", proto)
	}
	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	if !e.isRunning() {
		return fmt.Errorf("node must be authorized to set a link transport")
	}
	peer, err := e.resolvePeer(target)
	if err != nil {
		return err
	}
	if (isDirect || proto.Valid()) && !e.pinnedPeerRelay(peer.nodeKey).IsZero() {
		return fmt.Errorf("restore automatic relay selection before locking a direct link transport")
	}
	cfg := e.stateMgr.Get()
	if cfg.PeerTransports == nil {
		cfg.PeerTransports = make(map[string]types.TransportProto)
	}
	key := peer.nodeKey.String()
	switch {
	case isFirst || (isAuto && !e.holdPeerTransport):
		delete(cfg.PeerTransports, key)
	case isAuto:
		cfg.PeerTransports[key] = peerTransportAuto
	default:
		cfg.PeerTransports[key] = proto
	}
	if err := e.stateMgr.SetPeerTransports(cfg.PeerTransports); err != nil {
		return err
	}
	peer.firstTransport.Store(nil)
	peer.resetAutoPathState()
	e.loadPeerTransports(cfg.PeerTransports)
	e.recomputeMeshRoutes()
	e.requestImmediateHeartbeat()
	return nil
}

func (e *Engine) allowPeerTransport(key types.PublicKey, ep types.Endpoint, source incomingSource) bool {
	if e.peerDirectOnly(key) {
		return source == sourceDirect
	}
	p := e.manualPeerTransport(key)
	return p == "" || (source == sourceDirect && ep.Proto == p)
}

func (e *Engine) allowInboundPeerRoute(key types.PublicKey, source incomingSource, ret returnRoute) bool {
	cfg := e.configuredPeerRoute(key)
	if len(cfg) == 0 {
		return true
	}
	if source != sourcePeerRelay || !ret.hasMesh() {
		return false
	}
	if len(cfg) == 1 {
		hop := ret.meshHops[0]
		if hop.Target != cfg[0].Target {
			return false
		}
		return cfg[0].Proto == "" || hop.Proto == cfg[0].Proto
	}
	if int(ret.meshLen) != len(cfg) {
		return false
	}
	for i, want := range cfg {
		got := ret.meshHops[i]
		if got.Target != want.Target {
			return false
		}
		if want.Proto != "" && got.Proto != want.Proto {
			return false
		}
	}
	return true
}

func (e *Engine) allowInboundPeerPath(key types.PublicKey, ep types.Endpoint, source incomingSource, ret returnRoute) bool {
	if !e.allowPeerTransport(key, ep, source) {
		return false
	}
	return e.allowInboundPeerRoute(key, source, ret)
}

func (e *Engine) meshHopEndpoint(key types.PublicKey) (types.Endpoint, bool) {
	q, ok := e.meshHopQuality(key)
	return q.Endpoint, ok
}

// Mesh forwarding honors explicit protocol locks but does not inherit the
// first-carrier preference for locally originated direct traffic.
func (e *Engine) meshHopQuality(key types.PublicKey) (transport.PathQuality, bool) {
	if p := e.manualPeerTransport(key); p != "" {
		if !e.hub.HasProto(p) || (e.disableUDP && p.UsesUDP()) {
			return transport.PathQuality{}, false
		}
		return e.selector.BestQualityForProto(key, p)
	}
	return e.selector.BestQuality(key)
}

// A legacy node-wide lock becomes explicit locks for the peers in the first
// authorized map. Future peers start with the ordinary unconfigured behavior.
func (e *Engine) migratePeerTransport(legacy types.TransportProto, links map[string]types.TransportProto, peers []types.PeerNode) error {
	if legacy == "" || len(peers) == 0 {
		return nil
	}
	if links == nil {
		links = make(map[string]types.TransportProto, len(peers))
	}
	if legacy.Valid() {
		for _, peer := range peers {
			key := peer.NodeKey.String()
			if _, exists := links[key]; !exists {
				links[key] = legacy
			}
		}
	}
	if err := e.stateMgr.SetPeerTransports(links); err != nil {
		return fmt.Errorf("migrate saved peer transports: %w", err)
	}
	e.loadPeerTransports(links)
	return nil
}
