package engine

import (
	"fmt"
	"strings"

	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/pkg/types"
)

func (e *Engine) loadPeerTransports(saved map[string]types.TransportProto) {
	links := make(map[types.PublicKey]types.TransportProto, len(saved))
	for target, proto := range saved {
		if key, err := types.ParsePublicKey(target); err == nil && !key.IsZero() && proto.Valid() {
			links[key] = proto
		}
	}
	e.peerTransports.Store(&links)
}

func (e *Engine) manualPeerTransport(key types.PublicKey) types.TransportProto {
	if links := e.peerTransports.Load(); links != nil {
		return (*links)[key]
	}
	return ""
}

func (e *Engine) fixedPeerTransport(pr *peerRuntime) types.TransportProto {
	if pr == nil {
		return ""
	}
	if p := e.manualPeerTransport(pr.nodeKey); p != "" {
		return p
	}
	if e.holdPeerTransport {
		if p := pr.firstTransport.Load(); p != nil {
			return *p
		}
	}
	return ""
}

func (e *Engine) rememberPeerTransport(pr *peerRuntime, p types.TransportProto) {
	if e.holdPeerTransport && e.manualPeerTransport(pr.nodeKey) == "" && pr.firstTransport.Load() == nil && p.Valid() {
		pr.firstTransport.CompareAndSwap(nil, &p)
	}
}

func (e *Engine) peerTransportMode(key types.PublicKey) string {
	if p := e.manualPeerTransport(key); p != "" {
		return string(p)
	}
	if e.holdPeerTransport {
		return "first"
	}
	return "auto"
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

// SetPeerTransport pins locally originated and received traffic for one peer.
// Endpoint verification and control-plane traffic are unchanged.
func (e *Engine) SetPeerTransport(target string, proto types.TransportProto) error {
	target = strings.ToLower(strings.TrimSpace(target))
	if target == "" {
		return fmt.Errorf("a peer is required to lock a link transport")
	}
	if !proto.Valid() {
		return fmt.Errorf("invalid peer transport %q; use udp, tcp, hy2, or anytls", proto)
	}
	if !e.hub.HasProto(proto) || (e.disableUDP && proto.UsesUDP()) {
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
	cfg := e.stateMgr.Get()
	if cfg.PeerTransports == nil {
		cfg.PeerTransports = make(map[string]types.TransportProto)
	}
	cfg.PeerTransports[peer.nodeKey.String()] = proto
	if err := e.stateMgr.SetPeerTransports(cfg.PeerTransports); err != nil {
		return err
	}
	e.loadPeerTransports(cfg.PeerTransports)
	e.recomputeMeshRoutes()
	e.requestImmediateHeartbeat()
	return nil
}

func (e *Engine) allowPeerTransport(key types.PublicKey, ep types.Endpoint, source incomingSource) bool {
	p := e.manualPeerTransport(key)
	return p == "" || (source == sourceDirect && ep.Proto == p)
}

func (e *Engine) meshHopEndpoint(key types.PublicKey) (types.Endpoint, bool) {
	if p := e.manualPeerTransport(key); p != "" {
		if !e.hub.HasProto(p) || (e.disableUDP && p.UsesUDP()) {
			return types.Endpoint{}, false
		}
		q, ok := e.selector.BestQualityForProto(key, p)
		return q.Endpoint, ok
	}
	ep, _, ok := e.selector.BestEndpoint(key)
	return ep, ok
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
