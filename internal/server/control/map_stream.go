package control

import (
	"cmp"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"slices"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/server/acl"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	defaultMaxMapStreams  = 4096
	maxLiveStreamsPerNode = 2 // 1 active + at most 1 draining superseded handler
	netMapWrapperHeadroom = 64 * 1024
)

func (s *Server) mapStreamLimit() int {
	if s.maxMapStreams > 0 {
		return s.maxMapStreams
	}
	return defaultMaxMapStreams
}

// topologyWave captures a consistent store snapshot once per broadcast or lookup
// and caches per-node NetMap results so duplicate lookups for the same node and
// revision never re-scan the store or recompile ACL rules.
type topologyWave struct {
	revision   uint64
	updatedAt  time.Time
	ownerMode  bool
	networkID  string
	ownerEnv   *types.OwnerAuthorization
	verified   *owner.Verified
	ownerNodes map[types.NodeID]types.PeerNode
	ownerPeers []types.PeerNode

	legacyNodes map[types.NodeID]types.PeerNode
	legacyPeers []types.PeerNode
	legacyRules []types.FilterRule
	legacyDNS   types.DNSConfig
	relays      []types.RelayNode

	cache map[types.NodeID]types.NetMap
}

func (s *Server) captureTopologyWave(revision uint64) *topologyWave {
	w := &topologyWave{
		revision:  revision,
		updatedAt: time.Now().UTC(),
		cache:     make(map[types.NodeID]types.NetMap),
	}
	if trust, locked := s.store.OwnerTrust(); locked {
		w.ownerMode = true
		w.networkID = trust.NetworkID()
		env, verified, nodes := s.store.OwnerTopology()
		w.ownerEnv = env
		w.verified = verified
		w.ownerNodes = make(map[types.NodeID]types.PeerNode, len(nodes))
		w.ownerPeers = make([]types.PeerNode, 0, len(nodes))
		for _, sn := range nodes {
			n := sn.Node
			if n.KeyRevoked {
				continue
			}
			w.ownerNodes[n.ID] = types.PeerNode{ID: n.ID, NodeKey: n.NodeKey}
			if verified != nil && verified.Contains(n.NodeKey) {
				w.ownerPeers = append(w.ownerPeers, types.PeerNode{
					ID: n.ID, NodeKey: n.NodeKey, Endpoints: n.Endpoints, Links: n.Links,
					Online: n.Online, CanRelay: n.CanRelay,
				})
			}
		}
		fixed := estimateFixedNetMapBytes(types.NetMap{
			OwnerNetworkID:     w.networkID,
			OwnerAuthorization: w.ownerEnv,
			Revision:           w.revision,
			UpdatedAt:          w.updatedAt,
		})
		w.ownerPeers = trimPeersToBudget(w.ownerPeers, types.MaxControlMessageBytes-netMapWrapperHeadroom-fixed)
		return w
	}

	all, dnsCfg, staticRules, pol := s.store.TopologySnapshot()
	w.legacyNodes = make(map[types.NodeID]types.PeerNode, len(all))
	w.legacyPeers = make([]types.PeerNode, 0, len(all))
	allPeerNodes := make([]types.PeerNode, 0, len(all))
	for _, sn := range all {
		n := sn.Node
		if n.KeyRevoked {
			continue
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
	if s.cfg.RelayAddr != "" {
		w.relays = []types.RelayNode{{
			ID:          "default",
			Region:      "primary",
			Host:        s.cfg.PublicHost,
			RelayAddr:   s.cfg.RelayAddr,
			STUNAddr:    s.cfg.STUNAddr,
			STUNAltAddr: s.cfg.STUNAltAddr,
			UseTLS:      s.cfg.UseTLS,
		}}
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

// trimPeersToBudget ensures the JSON encoding of peers stays within budget so
// RegisterResponse and MapStreamEvent never exceed types.MaxControlMessageBytes.
// It preserves all peers and trims only dynamic Link hints first (retaining the
// lowest-cost mesh links), then excess Endpoints if still needed.
func trimPeersToBudget(peers []types.PeerNode, budget int) []types.PeerNode {
	if len(peers) == 0 || budget <= 0 {
		return peers
	}
	if raw, err := json.Marshal(peers); err == nil && len(raw) <= budget {
		return peers
	}

	trimmed := make([]types.PeerNode, len(peers))
	maxLinks := 0
	for i, p := range peers {
		trimmed[i] = p
		if len(p.Links) > 0 {
			links := slices.Clone(p.Links)
			slices.SortFunc(links, func(a, b types.PeerLink) int {
				return cmp.Compare(a.EffectiveCostMs(), b.EffectiveCostMs())
			})
			trimmed[i].Links = links
			if len(links) > maxLinks {
				maxLinks = len(links)
			}
		}
	}

	// Stage 1: progressively cap dynamic mesh links per peer.
	for capLinks := maxLinks / 2; ; capLinks /= 2 {
		for i := range trimmed {
			if len(trimmed[i].Links) > capLinks {
				if capLinks == 0 {
					trimmed[i].Links = nil
				} else {
					trimmed[i].Links = trimmed[i].Links[:capLinks]
				}
			}
		}
		if raw, err := json.Marshal(trimmed); err == nil && len(raw) <= budget {
			return trimmed
		}
		if capLinks == 0 {
			break
		}
	}

	// Stage 2: if still over budget after clearing all links, cap dynamic Endpoints
	// (keeping non-LAN endpoints first).
	maxEps := 0
	for i := range trimmed {
		if len(trimmed[i].Endpoints) > 0 {
			eps := slices.Clone(trimmed[i].Endpoints)
			slices.SortStableFunc(eps, func(a, b types.Endpoint) int {
				if a.IsLAN == b.IsLAN {
					return 0
				}
				if !a.IsLAN {
					return -1
				}
				return 1
			})
			trimmed[i].Endpoints = eps
			if len(eps) > maxEps {
				maxEps = len(eps)
			}
		}
	}
	for capEps := maxEps / 2; ; capEps /= 2 {
		for i := range trimmed {
			if len(trimmed[i].Endpoints) > capEps {
				if capEps == 0 {
					trimmed[i].Endpoints = nil
				} else {
					trimmed[i].Endpoints = trimmed[i].Endpoints[:capEps]
				}
			}
		}
		if raw, err := json.Marshal(trimmed); err == nil && len(raw) <= budget {
			return trimmed
		}
		if capEps == 0 {
			break
		}
	}
	return trimmed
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

func (s *Server) buildNetMapFor(selfID types.NodeID) (types.NetMap, bool) {
	return s.captureTopologyWave(s.revision.Load()).netMapFor(selfID)
}

func (s *Server) broadcastTopologyChange() {
	s.broadcastMu.Lock()
	defer s.broadcastMu.Unlock()
	rev := s.revision.Add(1)
	s.subMu.RLock()
	subs := make([]*subscriber, 0, len(s.subscribers))
	for _, sub := range s.subscribers {
		subs = append(subs, sub)
	}
	s.subMu.RUnlock()
	if len(subs) == 0 {
		return
	}

	wave := s.captureTopologyWave(rev)
	for _, sub := range subs {
		nm, ok := wave.netMapFor(sub.nodeID)
		if !ok {
			continue
		}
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
	if !s.checkOwnerNetwork(w, r.URL.Query().Get("ownerNetworkId")) {
		return
	}
	if r.ContentLength != 0 {
		writeError(w, http.StatusBadRequest, "map stream does not accept a request body")
		return
	}
	_, ok := w.(http.Flusher)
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
	// stream for this node.
	var oldSub *subscriber
	s.subMu.Lock()
	sn, ok := s.store.AuthenticateNode(nodeKey, bearer)
	if !ok {
		s.subMu.Unlock()
		writeError(w, http.StatusUnauthorized, "unauthorized node")
		return
	}
	oldSubID, replacing := s.nodeSubscribers[sn.Node.ID]
	if s.nodeLiveStreams[sn.Node.ID] >= maxLiveStreamsPerNode {
		s.subMu.Unlock()
		writeError(w, http.StatusServiceUnavailable, "too many concurrent map streams for node")
		return
	}
	if !replacing && s.liveStreams >= s.mapStreamLimit() {
		s.subMu.Unlock()
		writeError(w, http.StatusServiceUnavailable, "too many active map streams")
		return
	}
	var cameOnline bool
	err = s.store.UpdateAuthenticatedNode(nodeKey, bearer, func(node *types.PeerNode) bool {
		cameOnline = !node.Online
		if cameOnline {
			node.Online = true
			node.LastSeen = time.Now().UTC()
		}
		return cameOnline
	})
	if err != nil {
		s.subMu.Unlock()
		if errors.Is(err, store.ErrNodeAuth) {
			writeError(w, http.StatusUnauthorized, "unauthorized node")
		} else {
			writeError(w, http.StatusInternalServerError, "could not persist node state")
		}
		return
	}
	if replacing {
		oldSub = s.subscribers[oldSubID]
		delete(s.subscribers, oldSubID)
	}
	sub := &subscriber{
		nodeID:      sn.Node.ID,
		nodeKey:     sn.Node.NodeKey,
		ch:          make(chan types.NetMap, 2),
		done:        make(chan struct{}),
		cancelWrite: func() { _ = rc.SetWriteDeadline(time.Unix(1, 0)) },
	}
	s.nextSubID++
	subID := s.nextSubID
	s.subscribers[subID] = sub
	s.nodeSubscribers[sn.Node.ID] = subID
	s.liveStreams++
	s.nodeLiveStreams[sn.Node.ID]++
	s.subMu.Unlock()

	if oldSub != nil {
		oldSub.close()
	}
	if cameOnline {
		s.broadcastTopologyChange()
	}

	defer func() {
		sub.close()
		s.subMu.Lock()
		delete(s.subscribers, subID)
		s.liveStreams--
		if s.nodeLiveStreams[sn.Node.ID] <= 1 {
			delete(s.nodeLiveStreams, sn.Node.ID)
		} else {
			s.nodeLiveStreams[sn.Node.ID]--
		}
		var wentOffline bool
		if s.nodeSubscribers[sn.Node.ID] == subID {
			delete(s.nodeSubscribers, sn.Node.ID)
			err := s.store.UpdateAuthenticatedNode(nodeKey, bearer, func(node *types.PeerNode) bool {
				wentOffline = node.Online
				node.Online = false
				node.LastSeen = time.Now().UTC()
				return wentOffline
			})
			wentOffline = wentOffline && err == nil
		}
		s.subMu.Unlock()
		if wentOffline {
			s.broadcastTopologyChange()
		}
	}()

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	enc := json.NewEncoder(w)
	writeEvent := func(ev types.MapStreamEvent) bool {
		if !s.authenticateNodeToken(nodeKey, bearer) {
			return false
		}
		sub.deadlineMu.Lock()
		if sub.closed {
			sub.deadlineMu.Unlock()
			return false
		}
		_ = rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
		sub.deadlineMu.Unlock()

		if err := enc.Encode(ev); err != nil {
			return false
		}
		if err := rc.Flush(); err != nil {
			return false
		}

		sub.deadlineMu.Lock()
		if !sub.closed {
			_ = rc.SetWriteDeadline(time.Time{})
		}
		sub.deadlineMu.Unlock()
		return true
	}
	initMap, ok := s.buildNetMapFor(sn.Node.ID)
	if !ok || !writeEvent(types.MapStreamEvent{
		Type:   "netmap",
		NetMap: &initMap,
		SentAt: time.Now().UnixMilli(),
	}) {
		return
	}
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
			if !writeEvent(types.MapStreamEvent{
				Type:   "netmap",
				NetMap: &nm,
				SentAt: time.Now().UnixMilli(),
			}) {
				return
			}
			sentRevision = nm.Revision
		case <-keepalive.C:
			if !writeEvent(types.MapStreamEvent{
				Type:     "keepalive",
				Revision: s.revision.Load(),
				SentAt:   time.Now().UnixMilli(),
			}) {
				return
			}
		}
	}
}
