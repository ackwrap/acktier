package engine

import (
	"context"
	"errors"
	"log"
	"net"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/ctrlproxy"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	directControlDialTimeout   = 4 * time.Second
	relayControlDialTimeout    = 6 * time.Second
	controlRelayPreferTTL      = 2 * time.Minute
	bootstrapHandshakeInterval = 1500 * time.Millisecond
	maxCachedControlRelays     = 4
	maxControlRelayAttempts    = 3
)

func controlHostPort(u *url.URL) string {
	if u == nil {
		return ""
	}
	host := u.Hostname()
	if host == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	return net.JoinHostPort(host, port)
}

func (e *Engine) initCtrlProxy() {
	e.ctrlProxy = ctrlproxy.NewManager(ctrlproxy.Options{
		SendFrame:       e.sendCtrlProxyFrame,
		AllowServerPeer: e.allowCtrlProxyServerPeer,
		DialUpstream:    e.dialActiveControlDirect,
	})
}

func (e *Engine) allowCtrlProxyServerPeer(peerKey types.PublicKey) bool {
	if !e.isRunning() || !e.effectiveCanRelay() {
		return false
	}
	e.mu.RLock()
	hasCtrl := e.activeControlAddr != ""
	pr := e.peersByKey[peerKey]
	e.mu.RUnlock()
	return hasCtrl && pr != nil
}

func (e *Engine) dialActiveControlDirect(ctx context.Context) (net.Conn, error) {
	e.mu.RLock()
	addr := e.activeControlAddr
	e.mu.RUnlock()
	if addr == "" {
		return nil, errors.New("ctrlproxy: relay has no active control server")
	}
	return e.directControlDial(ctx, "tcp", addr)
}

const (
	ctrlProxyReplyTTL        = 10 * time.Minute
	ctrlProxyReplyMaxEntries = 256
)

type ctrlProxyStreamKey struct {
	peer     types.PublicKey
	streamID uint64
}

type ctrlProxyReplyEntry struct {
	initiated bool
	route     returnRoute
	updatedAt time.Time
}

func (e *Engine) deleteCtrlProxyRepliesForPeerLocked(peer types.PublicKey) {
	for key := range e.ctrlProxyReplies {
		if key.peer == peer {
			delete(e.ctrlProxyReplies, key)
		}
	}
}

func (e *Engine) pruneCtrlProxyRepliesLocked(now time.Time) {
	if len(e.ctrlProxyReplies) == 0 {
		return
	}
	for key, entry := range e.ctrlProxyReplies {
		if now.Sub(entry.updatedAt) > ctrlProxyReplyTTL {
			delete(e.ctrlProxyReplies, key)
		}
	}
	for len(e.ctrlProxyReplies) >= ctrlProxyReplyMaxEntries {
		var oldestKey ctrlProxyStreamKey
		var oldestAt time.Time
		first := true
		for key, entry := range e.ctrlProxyReplies {
			if first || entry.updatedAt.Before(oldestAt) {
				oldestKey, oldestAt, first = key, entry.updatedAt, false
			}
		}
		delete(e.ctrlProxyReplies, oldestKey)
	}
}

func (e *Engine) handleInboundCtrlProxyFrame(pr *peerRuntime, peerKey types.PublicKey, raw []byte, srcEp types.Endpoint, srcMode incomingSource, reply returnRoute) bool {
	if !ctrlproxy.IsFrame(raw) || e.ctrlProxy == nil {
		return false
	}
	if srcMode == sourceDirect && srcEp.Addr != "" {
		e.onAuthenticatedInboundDirectRx(pr, peerKey, srcEp)
	}
	if frame, ok := ctrlproxy.Parse(raw); ok {
		key := ctrlProxyStreamKey{peer: peerKey, streamID: frame.StreamID}
		now := time.Now()
		e.ctrlMu.Lock()
		if frame.Kind == ctrlproxy.KindRST {
			delete(e.ctrlProxyReplies, key)
		} else {
			if e.ctrlProxyReplies == nil {
				e.ctrlProxyReplies = make(map[ctrlProxyStreamKey]ctrlProxyReplyEntry)
			}
			if reply.hasDirect() {
				for existingKey, existing := range e.ctrlProxyReplies {
					if existingKey.peer == peerKey && !existing.initiated && existing.route.hasDirect() && existing.route.direct != reply.direct {
						existing.route = reply
						e.ctrlProxyReplies[existingKey] = existing
					}
				}
			}
			old, exists := e.ctrlProxyReplies[key]
			if !exists {
				e.pruneCtrlProxyRepliesLocked(now)
			}
			if !exists || !old.initiated || reply.strict {
				e.ctrlProxyReplies[key] = ctrlProxyReplyEntry{route: reply, updatedAt: now}
			}
		}
		e.ctrlMu.Unlock()
	}
	return e.ctrlProxy.HandleFrame(peerKey, raw)
}

func (e *Engine) sendCtrlProxyFrame(peerKey types.PublicKey, raw []byte) {
	if pr := e.getPeerRuntime(peerKey); pr != nil && e.isRunning() {
		var ret returnRoute
		if frame, ok := ctrlproxy.Parse(raw); ok {
			key := ctrlProxyStreamKey{peer: peerKey, streamID: frame.StreamID}
			now := time.Now()
			e.ctrlMu.Lock()
			if frame.Kind == ctrlproxy.KindSYN {
				if e.ctrlProxyReplies == nil {
					e.ctrlProxyReplies = make(map[ctrlProxyStreamKey]ctrlProxyReplyEntry)
				}
				if _, exists := e.ctrlProxyReplies[key]; !exists {
					e.pruneCtrlProxyRepliesLocked(now)
				}
				e.ctrlProxyReplies[key] = ctrlProxyReplyEntry{initiated: true, updatedAt: now}
			} else if entry, found := e.ctrlProxyReplies[key]; found {
				if !entry.initiated {
					ret = entry.route
				}
				if frame.Kind == ctrlproxy.KindRST {
					delete(e.ctrlProxyReplies, key)
				} else {
					entry.updatedAt = now
					e.ctrlProxyReplies[key] = entry
				}
			}
			e.ctrlMu.Unlock()
		}
		if ret.hasDirect() && !e.selector.HasVerifiedEndpoint(peerKey, ret.direct) {
			ret = returnRoute{}
		}
		e.encryptAndDispatchToPeer(pr, raw, ret)
		return
	}
	if !e.isBootstrapRelay(peerKey) {
		return
	}
	wire, err := e.cryptoMgr.SealOrQueuePacketInto(nil, peerKey, raw)
	if err == nil && wire != nil {
		e.sendBootstrapWire(peerKey, wire)
		return
	}
	now := time.Now()
	e.ctrlMu.Lock()
	if e.bootstrapLastHS == nil {
		e.bootstrapLastHS = make(map[types.PublicKey]time.Time)
	}
	canInit := now.Sub(e.bootstrapLastHS[peerKey]) >= bootstrapHandshakeInterval
	if canInit {
		e.bootstrapLastHS[peerKey] = now
	}
	e.ctrlMu.Unlock()
	if canInit {
		if initPkt, hErr := e.cryptoMgr.InitiateMissingHandshake(peerKey); hErr == nil && initPkt != nil {
			e.sendBootstrapWire(peerKey, initPkt)
		}
	}
}

func (e *Engine) sendBootstrapDirect(ctx context.Context, raw types.Endpoint, wire []byte) error {
	ep, ok := e.selector.SanitizeEndpoint(raw)
	if !ok || !e.hub.HasProto(ep.Proto) || (e.disableUDP && ep.Proto.UsesUDP()) {
		return errors.New("invalid or disabled bootstrap endpoint")
	}
	return e.hub.Send(ctx, ep, wire)
}

func (e *Engine) sendBootstrapWire(peerKey types.PublicKey, wire []byte) {
	kind, _, _, _ := protocol.ParseHeader(wire)
	handshake := kind == protocol.PacketHandshakeInit
	var tried types.Endpoint
	if ep, _, ok := e.selector.BestEndpoint(peerKey); ok && ep.Addr != "" {
		tried = ep
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := e.sendBootstrapDirect(ctx, ep, wire)
		cancel()
		if err == nil && !handshake {
			return
		}
	}
	e.ctrlMu.Lock()
	entry := e.bootstrapRelays[peerKey]
	eps := append([]types.Endpoint(nil), entry.Endpoints...)
	e.ctrlMu.Unlock()
	for _, ep := range eps {
		if ep.Addr == "" || ep == tried {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := e.sendBootstrapDirect(ctx, ep, wire)
		cancel()
		// A successful UDP write cannot prove that a cached address still reaches
		// the relay. Probe the other candidates until the handshake authenticates one.
		if err == nil && !handshake {
			return
		}
	}
}

func (e *Engine) hasControlBootstrap() bool {
	return e.bootstrapActive.Load()
}

func (e *Engine) isBootstrapRelay(peerKey types.PublicKey) bool {
	if !e.bootstrapActive.Load() {
		return false
	}
	e.ctrlMu.Lock()
	_, ok := e.bootstrapRelays[peerKey]
	e.ctrlMu.Unlock()
	return ok
}

func (e *Engine) activateControlBootstrap(relays []state.ControlRelayEntry) {
	if len(relays) == 0 {
		return
	}
	keys := make([]types.PublicKey, 0, len(relays))
	m := make(map[types.PublicKey]state.ControlRelayEntry, len(relays))
	for _, r := range relays {
		if r.NodeKey.IsZero() || r.NodeKey == e.cryptoMgr.LocalPublicKey() {
			continue
		}
		m[r.NodeKey] = r
		keys = append(keys, r.NodeKey)
	}
	if len(keys) == 0 {
		return
	}
	e.ctrlMu.Lock()
	e.bootstrapRelays = m
	e.ctrlMu.Unlock()
	e.bootstrapActive.Store(true)
	e.cryptoMgr.SetAuthorizedPeers(keys)
	for _, r := range relays {
		if len(r.Endpoints) > 0 {
			e.selector.SyncCandidates(r.NodeKey, r.Endpoints)
		}
	}
}

func (e *Engine) clearControlBootstrap() {
	if !e.bootstrapActive.Swap(false) {
		return
	}
	e.ctrlMu.Lock()
	e.bootstrapRelays = nil
	e.bootstrapLastHS = nil
	e.ctrlMu.Unlock()
}

// handleBootstrapWirePacket processes ONLY authenticated handshake, probe, and
// ctrlproxy frames from cached relay peers during cold-boot recovery before a
// fresh NetMap is obtained.
func (e *Engine) handleBootstrapWirePacket(pkt []byte, srcEp types.Endpoint, connID uint64) {
	if !e.bootstrapActive.Load() || srcEp.Addr == "" {
		return
	}
	pType, _, _, err := protocol.ParseHeader(pkt)
	if err != nil {
		return
	}
	switch pType {
	case protocol.PacketHandshakeInit:
		peerKey, ackPkt, queued, err := e.cryptoMgr.HandleHandshakeInit(pkt)
		if err != nil || !e.isBootstrapRelay(peerKey) {
			return
		}
		e.hub.MarkStreamAuthenticated(srcEp, connID)
		e.selector.RecordRx(peerKey, srcEp, 0)
		_ = e.sendBootstrapDirect(context.Background(), srcEp, ackPkt)
		e.flushBootstrapQueued(peerKey, queued)
	case protocol.PacketHandshakeAck:
		peerKey, queued, err := e.cryptoMgr.HandleHandshakeAck(pkt)
		if err != nil || !e.isBootstrapRelay(peerKey) {
			return
		}
		e.hub.MarkStreamAuthenticated(srcEp, connID)
		e.selector.RecordRx(peerKey, srcEp, 0)
		e.flushBootstrapQueued(peerKey, queued)
	case protocol.PacketPing:
		localPub := e.cryptoMgr.LocalPublicKey()
		_, sender, probeID, txNano, _, authOK, err := protocol.DecodeAndVerifyProbePacket(pkt, localPub, e.cryptoMgr.VerifyControl)
		if err != nil || !authOK || !e.isBootstrapRelay(sender) {
			return
		}
		msgAge := time.Since(time.Unix(0, txNano))
		if msgAge > 30*time.Second || msgAge < -30*time.Second {
			return
		}
		if pong, pErr := e.buildAuthProbe(protocol.PacketPong, sender, probeID, txNano, srcEp.Addr); pErr == nil {
			_ = e.sendBootstrapDirect(context.Background(), srcEp, pong)
		}
	case protocol.PacketData:
		peerKey, plain, err := e.cryptoMgr.OpenPacket(pkt)
		if err != nil || !e.isBootstrapRelay(peerKey) || !ctrlproxy.IsFrame(plain) {
			return
		}
		e.hub.MarkStreamAuthenticated(srcEp, connID)
		e.selector.RecordRx(peerKey, srcEp, 0)
		e.ctrlProxy.HandleFrame(peerKey, plain)
	}
}

func (e *Engine) flushBootstrapQueued(peerKey types.PublicKey, queued [][]byte) {
	for _, raw := range queued {
		if !ctrlproxy.IsFrame(raw) {
			continue
		}
		if wire, err := e.cryptoMgr.SealPacket(peerKey, raw); err == nil {
			e.sendBootstrapWire(peerKey, wire)
		}
	}
}

type controlRelayCandidate struct {
	key   types.PublicKey
	name  string
	rttMs float64
	tier  int // 0 = verified direct, 1 = mesh route, 2 = online unverified fallback
}

func (e *Engine) controlRelayCandidates() []controlRelayCandidate {
	selfKey := e.cryptoMgr.LocalPublicKey()
	if e.isRunning() {
		var out []controlRelayCandidate
		e.mu.RLock()
		for k, pr := range e.peersByKey {
			if k == selfKey {
				continue
			}
			pr.mu.RLock()
			canRelay := pr.meta.CanRelay && !pr.meta.KeyRevoked
			online := pr.meta.Online
			name := pr.meta.Name
			hasEps := len(pr.meta.Endpoints) > 0
			pr.mu.RUnlock()
			if !canRelay {
				continue
			}
			if ep, rtt, ok := e.selector.BestEndpoint(k); ok && ep.Addr != "" {
				out = append(out, controlRelayCandidate{
					key: k, name: name, rttMs: rtt, tier: 0,
				})
			} else if online {
				if rt, ok := e.meshRouter.LookupRelay(k); ok {
					out = append(out, controlRelayCandidate{
						key: k, name: name, rttMs: rt.TotalCostMs, tier: 1,
					})
				} else if hasEps {
					out = append(out, controlRelayCandidate{
						key: k, name: name, rttMs: 1e6, tier: 2,
					})
				}
			}
		}
		e.mu.RUnlock()
		sort.Slice(out, func(i, j int) bool {
			if out[i].tier != out[j].tier {
				return out[i].tier < out[j].tier
			}
			if out[i].rttMs != out[j].rttMs {
				return out[i].rttMs < out[j].rttMs
			}
			return out[i].name < out[j].name
		})
		return out
	}

	// Cold-boot fallback using cached CanRelay peers from the last authorized NetMap.
	cached := e.stateMgr.Get().ControlRelays
	if len(cached) == 0 {
		return nil
	}
	e.activateControlBootstrap(cached)
	out := make([]controlRelayCandidate, 0, len(cached))
	for _, r := range cached {
		if r.NodeKey.IsZero() || r.NodeKey == selfKey {
			continue
		}
		out = append(out, controlRelayCandidate{key: r.NodeKey, name: r.Name, tier: 0})
	}
	return out
}

func (e *Engine) dialControlViaRelay(ctx context.Context) (net.Conn, error) {
	if e.ctrlProxy == nil {
		return nil, errors.New("ctrlproxy unavailable")
	}
	candidates := e.controlRelayCandidates()
	if len(candidates) == 0 {
		return nil, errors.New("no relay peers available for control proxy")
	}
	limit := min(len(candidates), maxControlRelayAttempts)
	var lastErr error
	for _, cand := range candidates[:limit] {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		attemptCtx, cancel := context.WithTimeout(ctx, relayControlDialTimeout)
		conn, err := e.ctrlProxy.Dial(attemptCtx, cand.key)
		cancel()
		if err == nil {
			label := cand.name
			if label == "" {
				label = cand.key.ShortString()
			}
			return &controlRelayConn{Conn: conn, relay: label}, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("control proxy dial failed")
	}
	return nil, lastErr
}

func (e *Engine) cacheControlRelays(nm types.NetMap) {
	if nm.Self.ID == 0 {
		return
	}
	selfKey := e.cryptoMgr.LocalPublicKey()
	type ranked struct {
		entry state.ControlRelayEntry
		rttMs float64
		hasEp bool
	}
	var list []ranked
	for _, p := range nm.Peers {
		if !p.Online || !p.CanRelay || p.KeyRevoked || p.NodeKey.IsZero() || p.NodeKey == selfKey {
			continue
		}
		var eps []types.Endpoint
		seen := make(map[types.Endpoint]bool)
		bestRTT := 1e9
		var hasVerified bool
		if best, rtt, ok := e.selector.BestEndpoint(p.NodeKey); ok && best.Addr != "" {
			best.IsLAN = false
			seen[best] = true
			eps = append(eps, best)
			bestRTT = rtt
			hasVerified = true
		}
		for _, ep := range p.Endpoints {
			ep.IsLAN = false
			if ep.Addr == "" || seen[ep] {
				continue
			}
			seen[ep] = true
			eps = append(eps, ep)
			if len(eps) >= 6 {
				break
			}
		}
		if len(eps) == 0 {
			continue
		}
		list = append(list, ranked{
			entry: state.ControlRelayEntry{NodeKey: p.NodeKey, Name: p.Name, Endpoints: eps},
			rttMs: bestRTT,
			hasEp: hasVerified,
		})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].hasEp != list[j].hasEp {
			return list[i].hasEp
		}
		if list[i].rttMs != list[j].rttMs {
			return list[i].rttMs < list[j].rttMs
		}
		return list[i].entry.Name < list[j].entry.Name
	})
	if len(list) > maxCachedControlRelays {
		list = list[:maxCachedControlRelays]
	}
	next := make([]state.ControlRelayEntry, len(list))
	for i, r := range list {
		next[i] = r.entry
	}
	if controlRelaysEqual(e.stateMgr.Get().ControlRelays, next) {
		return
	}
	if err := e.stateMgr.Update(func(s *state.ConfigState) {
		s.ControlRelays = next
	}); err != nil {
		log.Printf("[engine] persist control relay cache: %v", err)
	}
}

func controlRelaysEqual(a, b []state.ControlRelayEntry) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].NodeKey != b[i].NodeKey || a[i].Name != b[i].Name || !slices.Equal(a[i].Endpoints, b[i].Endpoints) {
			return false
		}
	}
	return true
}
