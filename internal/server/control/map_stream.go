package control

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/server/acl"
	"github.com/ackwrap/acktier/internal/server/presence"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	defaultMaxMapStreams      = 4096
	defaultMaxDrainingStreams = 256
	maxLiveStreamsPerNode     = 2 // 1 active + at most 1 draining superseded handler
	netMapWrapperHeadroom     = 64 * 1024
	defaultOfflineGrace       = 30 * time.Second
	streamWriteDeadline       = 15 * time.Second
)

type offlineGraceEntry struct {
	key   types.PublicKey
	timer *time.Timer
}

func (s *Server) mapStreamLimit() int {
	if s.maxMapStreams > 0 {
		return s.maxMapStreams
	}
	return defaultMaxMapStreams
}

func (s *Server) drainingStreamLimit() int {
	if s.maxDrainingStreams > 0 {
		return s.maxDrainingStreams
	}
	limit := s.mapStreamLimit() / 4
	if limit < 1 {
		limit = 1
	}
	if limit > defaultMaxDrainingStreams {
		limit = defaultMaxDrainingStreams
	}
	return limit
}

// pendingStreamLimit reserves the majority of mapStreamLimit for approved nodes
// so unapproved/pending registrations can never starve production nodes.
func (s *Server) pendingStreamLimit() int {
	if s.maxPendingStreams > 0 {
		return s.maxPendingStreams
	}
	ms := s.mapStreamLimit()
	if ms <= 1 {
		return 0
	}
	limit := ms / 8
	if limit < 1 {
		limit = 1
	}
	if limit > 64 {
		limit = 64
	}
	return limit
}

// topologyWave captures a consistent store snapshot once per broadcast or lookup
// and caches per-node NetMap results so duplicate lookups for the same node and
// revision never re-scan the store or recompile ACL rules.
type topologyWave struct {
	revision      uint64
	updatedAt     time.Time
	ownerMode     bool
	networkID     string
	ownerEnv      *types.OwnerAuthorization
	verified      *owner.Verified
	ownerGrants   map[string]time.Time
	ownerNodes    map[types.NodeID]types.PeerNode
	ownerPeers    []types.PeerNode
	centerNodeKey types.PublicKey

	legacyNodes map[types.NodeID]types.PeerNode
	legacyPeers []types.PeerNode
	legacyRules []types.FilterRule
	legacyDNS   types.DNSConfig
	relays      []types.RelayNode

	cache map[types.NodeID]types.NetMap
}

func (rt *tenantRuntime) captureTopologyWave(revision uint64, live presence.TenantSnapshot) *topologyWave {
	w := &topologyWave{
		revision:  revision,
		updatedAt: time.Now().UTC(),
		cache:     make(map[types.NodeID]types.NetMap),
	}
	if trust, locked := rt.store.OwnerTrust(); locked {
		w.ownerMode = true
		w.networkID = trust.NetworkID()
		env, verified, grants, nodes := rt.store.OwnerMapTopology()
		w.ownerEnv = env
		w.verified = verified
		centerKey := rt.server.centerNodeKeyFor(rt.tenantID)
		if !centerKey.IsZero() && w.ownerApproved(centerKey) {
			w.centerNodeKey = centerKey
		}
		w.ownerGrants = grants
		w.ownerNodes = make(map[types.NodeID]types.PeerNode, len(nodes))
		w.ownerPeers = make([]types.PeerNode, 0, len(nodes))
		for _, sn := range nodes {
			n := sn.Node
			live.ApplyToPeer(&n)
			if n.KeyRevoked {
				continue
			}
			self := types.PeerNode{ID: n.ID, NodeKey: n.NodeKey}
			if w.ownerApproved(n.NodeKey) {
				self.Hostname = n.Hostname
				w.ownerPeers = append(w.ownerPeers, types.PeerNode{
					ID: n.ID, NodeKey: n.NodeKey, Endpoints: n.Endpoints, Links: n.Links,
					Online: n.Online, CanRelay: n.CanRelay, Hostname: n.Hostname,
					MeshSourceRoute: n.MeshSourceRoute,
				})
			}
			w.ownerNodes[n.ID] = self
		}
		fixed := estimateFixedNetMapBytes(types.NetMap{
			OwnerNetworkID:     w.networkID,
			OwnerAuthorization: w.ownerEnv,
			CenterNodeKey:      w.centerNodeKey,
			Revision:           w.revision,
			UpdatedAt:          w.updatedAt,
		})
		w.ownerPeers = trimPeersToBudget(w.ownerPeers, types.MaxControlMessageBytes-netMapWrapperHeadroom-fixed)
		return w
	}

	all, dnsCfg, staticRules, pol := rt.store.TopologySnapshot()
	w.legacyNodes = make(map[types.NodeID]types.PeerNode, len(all))
	w.legacyPeers = make([]types.PeerNode, 0, len(all))
	allPeerNodes := make([]types.PeerNode, 0, len(all))
	for _, sn := range all {
		n := sn.Node
		live.ApplyToPeer(&n)
		n.NAT = types.NATReport{}
		if n.KeyRevoked {
			continue
		}
		if n.IPv6Support == types.IPv6Unavailable {
			n.IPv6 = netip.Addr{}
		}
		n.AllowedIPs = buildAllowedIPs(n)
		allPeerNodes = append(allPeerNodes, n)
		w.legacyNodes[n.ID] = n
		peerCopy := n
		// Never expose another node's MachineKey to peers!
		peerCopy.MachineKey = types.PublicKey{}
		w.legacyPeers = append(w.legacyPeers, peerCopy)
	}
	compiledRules, err := acl.Compile(pol, allPeerNodes)
	if err != nil {
		log.Printf("[control] ACL compilation failed: %v", err)
		staticRules = []types.FilterRule{owner.DenyAll()}
	} else if len(compiledRules) > 0 {
		staticRules = compiledRules
	}
	w.legacyRules = staticRules
	w.legacyDNS = dnsCfg
	if rn, ok := rt.server.effectiveRelayNode(); ok {
		w.relays = []types.RelayNode{rn}
	}
	fixed := estimateFixedNetMapBytes(types.NetMap{
		Revision:     w.revision,
		Relays:       w.relays,
		PacketFilter: w.legacyRules,
		DNS:          w.legacyDNS,
		UpdatedAt:    w.updatedAt,
	})
	w.legacyPeers = trimPeersToBudget(w.legacyPeers, types.MaxControlMessageBytes-netMapWrapperHeadroom-fixed)
	return w
}

func estimateFixedNetMapBytes(base types.NetMap) int {
	raw, err := json.Marshal(base)
	if err != nil {
		return 0
	}
	// Add 16 KiB cushion for Self node metadata.
	return len(raw) + 16*1024
}

func (w *topologyWave) ownerApproved(key types.PublicKey) bool {
	return w.verified != nil && w.updatedAt.Before(w.verified.Snapshot.ExpiresAt) && w.verified.Contains(key)
}

func (w *topologyWave) netMapFor(selfID types.NodeID) (types.NetMap, bool) {
	if cached, ok := w.cache[selfID]; ok {
		return cached, true
	}
	if w.ownerMode {
		self, ok := w.ownerNodes[selfID]
		if !ok {
			return types.NetMap{}, false
		}
		if !w.ownerApproved(self.NodeKey) {
			// A prior signed grant can outlive the stream or center process.
			// Send its withdrawal without endpoint hints even on reconnect.
			nm := types.NetMap{
				OwnerNetworkID: w.networkID,
				Revision:       w.revision,
				Self:           self,
				UpdatedAt:      w.updatedAt,
			}
			if w.updatedAt.Before(w.ownerGrants[self.NodeKey.String()]) {
				nm.OwnerAuthorization = w.ownerEnv
			}
			w.cache[selfID] = nm
			return nm, true
		}
		peers := make([]types.PeerNode, 0, len(w.ownerPeers))
		for _, p := range w.ownerPeers {
			if p.ID == selfID {
				continue
			}
			p.ID = 0
			peers = append(peers, p)
		}
		nm := types.NetMap{
			OwnerNetworkID:     w.networkID,
			OwnerAuthorization: w.ownerEnv,
			CenterNodeKey:      w.centerNodeKey,
			Revision:           w.revision,
			Self:               self,
			Peers:              peers,
			UpdatedAt:          w.updatedAt,
		}
		w.cache[selfID] = nm
		return nm, true
	}

	self, ok := w.legacyNodes[selfID]
	if !ok {
		return types.NetMap{}, false
	}
	peers := make([]types.PeerNode, 0, len(w.legacyPeers))
	for _, p := range w.legacyPeers {
		if p.ID == selfID {
			continue
		}
		peers = append(peers, p)
	}
	nm := types.NetMap{
		Revision:     w.revision,
		Self:         self,
		Peers:        peers,
		Relays:       w.relays,
		PacketFilter: w.legacyRules,
		DNS:          w.legacyDNS,
		UpdatedAt:    w.updatedAt,
	}
	w.cache[selfID] = nm
	return nm, true
}

func (rt *tenantRuntime) buildNetMapFor(selfID types.NodeID) (types.NetMap, bool) {
	return rt.captureTopologyWave(rt.revision.Load(), rt.server.presence.SnapshotTenant(rt.tenantID)).netMapFor(selfID)
}

// removeSubscriberLocked releases the active slot. The handler releases its
// draining/live slot only when it exits.
func (rt *tenantRuntime) removeSubscriberLocked(id uint64) *subscriber {
	sub := rt.subscribers[id]
	if sub != nil {
		delete(rt.subscribers, id)
		if sub.pending {
			rt.pendingStreams--
		}
		if rt.nodeSubscribers[sub.nodeID] == id {
			delete(rt.nodeSubscribers, sub.nodeID)
		}
	}
	return sub
}

func (rt *tenantRuntime) releaseMapStreamLocked(id types.NodeID) {
	rt.liveStreams--
	if rt.nodeLiveStreams[id] <= 1 {
		delete(rt.nodeLiveStreams, id)
	} else {
		rt.nodeLiveStreams[id]--
	}
}

func (rt *tenantRuntime) cancelOfflineTimerLocked(id types.NodeID) {
	if entry := rt.offlineTimers[id]; entry != nil {
		entry.timer.Stop()
		delete(rt.offlineTimers, id)
	}
}

func (rt *tenantRuntime) cancelOfflineTimerByKeyLocked(key types.PublicKey) {
	for id, entry := range rt.offlineTimers {
		if entry.key == key {
			entry.timer.Stop()
			delete(rt.offlineTimers, id)
		}
	}
}

func (rt *tenantRuntime) scheduleNodeOfflineLocked(id types.NodeID, nodeKey types.PublicKey) {
	rt.scheduleNodeOfflineAfterLocked(id, nodeKey, rt.server.offlineGracePeriod)
}

func (rt *tenantRuntime) scheduleNodeOfflineAfterLocked(id types.NodeID, nodeKey types.PublicKey, delay time.Duration) {
	rt.cancelOfflineTimerLocked(id)
	if delay <= 0 {
		return
	}
	entry := &offlineGraceEntry{key: nodeKey}
	entry.timer = time.AfterFunc(delay, func() {
		rt.subMu.Lock()
		if rt.offlineTimers[id] != entry {
			rt.subMu.Unlock()
			return
		}
		delete(rt.offlineTimers, id)
		if rt.nodeSubscribers[id] != 0 {
			rt.subMu.Unlock()
			return
		}
		wentOffline := rt.server.presence.SetOffline(rt.tenantID, nodeKey, time.Now().UTC())
		rt.subMu.Unlock()
		if wentOffline && rt.isOwnerApproved(nodeKey) {
			rt.triggerConnectivityBroadcast(nodeKey, time.Now(), true)
		}
	})
	rt.offlineTimers[id] = entry
}

func (rt *tenantRuntime) scheduleTopologyBroadcast() {
	delay := rt.server.broadcastCoalesce
	if delay <= 0 {
		rt.emitTopologyBroadcast()
		return
	}
	rt.broadcastSchedMu.Lock()
	if rt.metricBroadcastTimer != nil {
		rt.metricBroadcastTimer.Stop()
		rt.metricBroadcastTimer = nil
	}
	if rt.broadcastTimer != nil {
		rt.broadcastSchedMu.Unlock()
		return
	}
	rt.broadcastTimer = time.AfterFunc(delay, func() {
		rt.broadcastSchedMu.Lock()
		rt.broadcastTimer = nil
		rt.broadcastSchedMu.Unlock()
		rt.emitTopologyBroadcast()
	})
	rt.broadcastSchedMu.Unlock()
}

func (rt *tenantRuntime) scheduleMetricBroadcast() {
	delay := rt.server.metricBroadcastCoalesce
	if delay <= 0 {
		rt.scheduleTopologyBroadcast()
		return
	}
	rt.broadcastSchedMu.Lock()
	if rt.broadcastTimer != nil || rt.metricBroadcastTimer != nil {
		rt.broadcastSchedMu.Unlock()
		return
	}
	rt.metricBroadcastTimer = time.AfterFunc(delay, func() {
		rt.broadcastSchedMu.Lock()
		rt.metricBroadcastTimer = nil
		rt.broadcastSchedMu.Unlock()
		rt.emitTopologyBroadcast()
	})
	rt.broadcastSchedMu.Unlock()
}

func (rt *tenantRuntime) broadcastTopologyChange() {
	rt.mapStats.policyBroadcasts.Add(1)
	rt.emitTopologyBroadcast()
}

func (rt *tenantRuntime) emitTopologyBroadcast() {
	rt.broadcastSchedMu.Lock()
	if rt.broadcastTimer != nil {
		rt.broadcastTimer.Stop()
		rt.broadcastTimer = nil
	}
	if rt.metricBroadcastTimer != nil {
		rt.metricBroadcastTimer.Stop()
		rt.metricBroadcastTimer = nil
	}
	rt.broadcastSchedMu.Unlock()

	rt.broadcastMu.Lock()
	defer rt.broadcastMu.Unlock()
	rt.broadcastCount.Add(1)
	rev := rt.revision.Add(1)
	rt.subMu.Lock()
	live := rt.server.presence.SnapshotTenant(rt.tenantID)
	rt.lastBroadcast = live
	subs := make(map[uint64]*subscriber, len(rt.subscribers))
	for id, sub := range rt.subscribers {
		subs[id] = sub
	}
	rt.subMu.Unlock()
	if len(subs) == 0 {
		return
	}

	wave := rt.captureTopologyWave(rev, live)
	for id, sub := range subs {
		nm, ok := wave.netMapFor(sub.nodeID)
		if !ok || nm.Self.NodeKey != sub.nodeKey {
			continue
		}
		rt.subMu.Lock()
		if rt.subscribers[id] != sub {
			rt.subMu.Unlock()
			continue
		}
		if wave.ownerMode {
			pending := !wave.ownerApproved(sub.nodeKey)
			if pending != sub.pending {
				if pending {
					rt.pendingStreams++
				} else {
					rt.pendingStreams--
				}
				sub.pending = pending
			}
		}
		rt.subMu.Unlock()
		select {
		case sub.ch <- nm:
		default:
			select {
			case <-sub.ch:
			default:
			}
			select {
			case sub.ch <- nm:
			default:
			}
		}
	}
}

func (s *Server) handleNodeMapStream(w http.ResponseWriter, r *http.Request) {
	if s.platform == nil && s.tenantRuntime.ownerSetupPending() {
		writeError(w, http.StatusServiceUnavailable, "center setup is required; configure the owner in /admin/")
		return
	}
	if subRT, _, matched, ok := s.resolveHostSubdomain(w, r); matched {
		if !ok {
			return
		}
		if subRT.ownerSetupPending() {
			writeError(w, http.StatusServiceUnavailable, "center setup is required; configure the owner in /admin/")
			return
		}
	}
	bearer := extractBearer(r)
	if bearer == "" {
		writeError(w, http.StatusUnauthorized, "unauthorized node")
		return
	}
	nodeKeyStr := r.URL.Query().Get("nodeKey")
	nodeKey, err := types.ParsePublicKey(nodeKeyStr)
	if err != nil || nodeKey.IsZero() {
		writeError(w, http.StatusBadRequest, "invalid nodeKey query parameter")
		return
	}
	ownerNetID := r.URL.Query().Get("ownerNetworkId")
	rt, _, ok := s.resolveNodeTenant(w, r, ownerNetID, "", bearer)
	if !ok {
		return
	}
	if rt.ownerSetupPending() {
		writeError(w, http.StatusServiceUnavailable, "center setup is required; configure the owner in /admin/")
		return
	}
	if !rt.checkOwnerNetwork(w, ownerNetID) {
		return
	}
	if r.ContentLength != 0 {
		writeError(w, http.StatusBadRequest, "map stream does not accept a request body")
		return
	}
	_, ok = w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	// Only the response is streamed. Keep the server's request-body
	// timeout for other handlers without using it as a stream deadline.
	rc := http.NewResponseController(w)
	if err := rc.SetReadDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
		writeError(w, http.StatusInternalServerError, "could not clear stream read deadline")
		return
	}

	// Serialize admission with disconnectNodeSessions. Revalidate against the
	// store while holding subMu so obsolete keys cannot attach after a kick,
	// enforce both active and draining stream bounds, and replace any previous
	// stream for this node. NEVER write to durable storage while holding subMu!
	var oldSub *subscriber
	rt.subMu.Lock()
	sn, _, authed := rt.authenticateNodeForTenant(nodeKey, bearer)
	if !authed {
		rt.subMu.Unlock()
		writeError(w, http.StatusUnauthorized, "unauthorized node")
		return
	}
	oldSubID, replacing := rt.nodeSubscribers[sn.Node.ID]
	oldSub = rt.subscribers[oldSubID]
	if allowed, retryAfter := rt.allowMapStreamConnectLocked(sn.Node.ID, time.Now()); !allowed {
		retrySeconds := retryAfterSeconds(retryAfter)
		if oldSub == nil && rt.offlineTimers[sn.Node.ID] != nil {
			rt.extendOfflineTimerForRateLimitLocked(sn.Node.ID, nodeKey, time.Duration(retrySeconds)*time.Second)
		}
		rt.mapStats.rateLimited.Add(1)
		rt.subMu.Unlock()
		w.Header().Set("Retry-After", strconv.Itoa(retrySeconds))
		writeError(w, http.StatusTooManyRequests, "map stream reconnect rate limit exceeded")
		return
	}
	approved := rt.isOwnerApproved(sn.Node.NodeKey)
	draining := rt.liveStreams - len(rt.subscribers)
	if rt.nodeLiveStreams[sn.Node.ID] >= maxLiveStreamsPerNode {
		rt.subMu.Unlock()
		writeError(w, http.StatusServiceUnavailable, "too many concurrent map streams for node")
		return
	}
	if !approved && (oldSub == nil || !oldSub.pending) && rt.pendingStreams >= s.pendingStreamLimit() {
		// Withdrawal delivery must not depend on free pending subscription
		// slots. A bounded single response uses the shared draining budget.
		env := rt.store.OwnerWithdrawal(nodeKey, time.Now())
		if env != nil && draining < s.drainingStreamLimit() {
			rt.liveStreams++
			rt.nodeLiveStreams[sn.Node.ID]++
			rt.subMu.Unlock()
			defer func() {
				rt.subMu.Lock()
				rt.releaseMapStreamLocked(sn.Node.ID)
				rt.subMu.Unlock()
			}()
			if !rt.authenticateNodeToken(nodeKey, bearer) {
				writeError(w, http.StatusUnauthorized, "unauthorized node")
				return
			}
			now := time.Now().UTC()
			cw := &countingResponseWriter{ResponseWriter: w}
			w.Header().Set("Content-Type", "application/x-ndjson")
			w.Header().Set("Cache-Control", "no-cache")
			_ = rc.SetWriteDeadline(now.Add(10 * time.Second))
			err := json.NewEncoder(cw).Encode(types.MapStreamEvent{
				Type:   "netmap",
				SentAt: now.UnixMilli(),
				NetMap: &types.NetMap{
					OwnerNetworkID:     ownerNetID,
					OwnerAuthorization: env,
					Revision:           rt.revision.Load(),
					Self:               types.PeerNode{ID: sn.Node.ID, NodeKey: nodeKey},
					UpdatedAt:          now,
				},
			})
			if n := cw.written.Load(); n > 0 {
				rt.mapStats.initMapBytes.Add(uint64(n))
			}
			if err == nil {
				rt.mapStats.initMapsSent.Add(1)
			}
			return
		}
		rt.subMu.Unlock()
		writeError(w, http.StatusServiceUnavailable, "too many pending map streams")
		return
	}
	if replacing {
		if draining >= s.drainingStreamLimit() {
			rt.subMu.Unlock()
			writeError(w, http.StatusServiceUnavailable, "too many draining map streams")
			return
		}
	} else {
		if len(rt.subscribers) >= s.mapStreamLimit() || rt.liveStreams >= s.mapStreamLimit()+s.drainingStreamLimit() {
			rt.subMu.Unlock()
			writeError(w, http.StatusServiceUnavailable, "too many active map streams")
			return
		}
	}
	rt.cancelOfflineTimerLocked(sn.Node.ID)
	if replacing {
		rt.removeSubscriberLocked(oldSubID)
	}
	sub := &subscriber{
		nodeID:      sn.Node.ID,
		nodeKey:     sn.Node.NodeKey,
		pending:     !approved,
		ch:          make(chan types.NetMap, 2),
		done:        make(chan struct{}),
		cancelWrite: func() { _ = rc.SetWriteDeadline(time.Unix(1, 0)) },
	}
	rt.nextSubID++
	subID := rt.nextSubID
	rt.subscribers[subID] = sub
	rt.nodeSubscribers[sn.Node.ID] = subID
	if sub.pending {
		rt.pendingStreams++
	}
	rt.liveStreams++
	rt.nodeLiveStreams[sn.Node.ID]++
	rt.ensurePresenceSeeded(sn.Node)
	existingPresence, _ := s.presence.Get(rt.tenantID, nodeKey)
	cameOnline := s.presence.SetOnline(rt.tenantID, nodeKey, time.Now().UTC(), existingPresence.ControlMapPath, existingPresence.ControlViaRelay)
	rt.subMu.Unlock()

	if oldSub != nil {
		oldSub.close()
	}

	if cameOnline && approved {
		rt.triggerConnectivityBroadcast(nodeKey, time.Now(), true)
	}

	defer func() {
		sub.close()
		rt.subMu.Lock()
		wasCurrent := rt.nodeSubscribers[sn.Node.ID] == subID
		rt.removeSubscriberLocked(subID)
		rt.releaseMapStreamLocked(sn.Node.ID)
		wentOffline := false
		if wasCurrent {
			if s.offlineGracePeriod > 0 {
				rt.scheduleNodeOfflineLocked(sn.Node.ID, nodeKey)
			} else {
				wentOffline = s.presence.SetOffline(rt.tenantID, nodeKey, time.Now().UTC())
			}
		}
		rt.subMu.Unlock()
		if wentOffline && rt.isOwnerApproved(nodeKey) {
			rt.triggerConnectivityBroadcast(nodeKey, time.Now(), true)
		}
	}()

	useGzip := acceptsGzipEncoding(r.Header.Values("Accept-Encoding"))
	cw := &countingResponseWriter{ResponseWriter: w}
	rc = http.NewResponseController(cw)
	cw.Header().Set("Content-Type", "application/x-ndjson")
	cw.Header().Set("Cache-Control", "no-cache")
	cw.Header().Set("Connection", "keep-alive")
	cw.Header().Add("Vary", "Accept-Encoding")
	var gz *gzip.Writer
	var streamWriter io.Writer = cw
	if useGzip {
		if gw, err := gzip.NewWriterLevel(cw, gzip.BestSpeed); err == nil {
			cw.Header().Set("Content-Encoding", "gzip")
			gz = gw
			streamWriter = gw
			defer func() {
				sub.deadlineMu.Lock()
				if !sub.closed {
					_ = rc.SetWriteDeadline(time.Now().Add(2 * time.Second))
				}
				sub.deadlineMu.Unlock()
				_ = gz.Close()
			}()
		}
	}
	cw.WriteHeader(http.StatusOK)

	enc := json.NewEncoder(streamWriter)
	writeEvent := func(ev types.MapStreamEvent) (int64, bool) {
		if !rt.authenticateNodeToken(nodeKey, bearer) {
			return 0, false
		}
		sub.deadlineMu.Lock()
		if sub.closed {
			sub.deadlineMu.Unlock()
			return 0, false
		}
		_ = rc.SetWriteDeadline(time.Now().Add(streamWriteDeadline))
		sub.deadlineMu.Unlock()

		before := cw.written.Load()
		if err := enc.Encode(ev); err != nil {
			return cw.written.Load() - before, false
		}
		if gz != nil {
			if err := gz.Flush(); err != nil {
				return cw.written.Load() - before, false
			}
		}
		if err := rc.Flush(); err != nil {
			return cw.written.Load() - before, false
		}
		written := cw.written.Load() - before

		sub.deadlineMu.Lock()
		if !sub.closed {
			_ = rc.SetWriteDeadline(time.Time{})
		}
		sub.deadlineMu.Unlock()
		return written, true
	}
	initMap, ok := rt.buildNetMapFor(sn.Node.ID)
	if !ok {
		return
	}
	initBytes, wroteInit := writeEvent(types.MapStreamEvent{
		Type:   "netmap",
		NetMap: &initMap,
		SentAt: time.Now().UnixMilli(),
	})
	if initBytes > 0 {
		rt.mapStats.initMapBytes.Add(uint64(initBytes))
	}
	if !wroteInit {
		return
	}
	rt.mapStats.initMapsSent.Add(1)
	sentRevision := initMap.Revision

	keepalive := time.NewTicker(20 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-sub.done:
			return
		case nm := <-sub.ch:
			if nm.Revision <= sentRevision {
				continue
			}
			bcastBytes, wroteBcast := writeEvent(types.MapStreamEvent{
				Type:   "netmap",
				NetMap: &nm,
				SentAt: time.Now().UnixMilli(),
			})
			if bcastBytes > 0 {
				rt.mapStats.broadcastMapBytes.Add(uint64(bcastBytes))
			}
			if !wroteBcast {
				return
			}
			rt.mapStats.broadcastMapsSent.Add(1)
			sentRevision = nm.Revision
		case <-keepalive.C:
			// A broadcast increments the revision before delivering its snapshot.
			// Never renew an obsolete lease or announce a map still in the queue.
			if rt.revision.Load() != sentRevision {
				continue
			}
			if _, ok := writeEvent(types.MapStreamEvent{
				Type:     "keepalive",
				Revision: sentRevision,
				SentAt:   time.Now().UnixMilli(),
			}); !ok {
				return
			}
		}
	}
}

func acceptsGzipEncoding(values []string) bool {
	for _, raw := range values {
		for part := range strings.SplitSeq(raw, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			enc, params, hasParams := strings.Cut(part, ";")
			if !strings.EqualFold(strings.TrimSpace(enc), "gzip") {
				continue
			}
			if !hasParams {
				return true
			}
			accepted := true
			for param := range strings.SplitSeq(params, ";") {
				k, v, ok := strings.Cut(strings.TrimSpace(param), "=")
				if !ok || !strings.EqualFold(strings.TrimSpace(k), "q") {
					continue
				}
				q, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
				if err != nil || q <= 0 {
					accepted = false
				}
			}
			if accepted {
				return true
			}
		}
	}
	return false
}
