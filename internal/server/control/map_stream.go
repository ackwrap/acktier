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
	defaultMaxMapStreams       = 4096
	defaultMaxDrainingStreams  = 256
	maxLiveStreamsPerNode      = 2 // 1 active + at most 1 draining superseded handler
	netMapWrapperHeadroom      = 64 * 1024
)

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

// essentialMeshEdges identifies edges required to keep reachable Mesh routes
// valid under client routing constraints (Online peers only, transit hops must
// have CanRelay=true, and short leaf->relay->relay->leaf paths within MaxMeshHops).
func essentialMeshEdges(peers []types.PeerNode) map[[2]int]bool {
	n := len(peers)
	if n < 2 {
		return nil
	}
	idxByKey := make(map[types.PublicKey]int, n)
	for i, p := range peers {
		idxByKey[p.NodeKey] = i
	}
	type edge struct {
		u, v int
		cost float64
	}
	edgeKey := func(i, j int) [2]int {
		if i > j {
			i, j = j, i
		}
		return [2]int{i, j}
	}

	// Collect bidirectional lowest-cost edges strictly between Online peers.
	bestEdge := make(map[[2]int]float64)
	for i, p := range peers {
		if !p.Online {
			continue
		}
		for _, lk := range p.Links {
			j, ok := idxByKey[lk.Target]
			if !ok || j == i || !peers[j].Online {
				continue
			}
			k := edgeKey(i, j)
			cost := lk.EffectiveCostMs()
			if prev, exists := bestEdge[k]; !exists || cost < prev {
				bestEdge[k] = cost
			}
		}
	}
	if len(bestEdge) == 0 {
		return nil
	}

	essential := make(map[[2]int]bool, n*2)

	// Phase 1: Minimum Spanning Forest strictly across Online && CanRelay peers.
	// This preserves cross-region stepping-stone bridges without ever routing
	// transit traffic through offline or non-relay nodes.
	relayEdges := make([]edge, 0, len(bestEdge))
	for k, cost := range bestEdge {
		if peers[k[0]].CanRelay && peers[k[1]].CanRelay {
			relayEdges = append(relayEdges, edge{u: k[0], v: k[1], cost: cost})
		}
	}
	slices.SortFunc(relayEdges, func(a, b edge) int {
		if c := cmp.Compare(a.cost, b.cost); c != 0 {
			return c
		}
		if c := cmp.Compare(a.u, b.u); c != 0 {
			return c
		}
		return cmp.Compare(a.v, b.v)
	})

	parent := make([]int, n)
	for i := range parent {
		parent[i] = i
	}
	find := func(x int) int {
		for parent[x] != x {
			parent[x] = parent[parent[x]]
			x = parent[x]
		}
		return x
	}
	for _, e := range relayEdges {
		ru, rv := find(e.u), find(e.v)
		if ru != rv {
			parent[ru] = rv
			essential[edgeKey(e.u, e.v)] = true
		}
	}

	// Phase 2: Attach every Online peer (especially !CanRelay leaves) directly
	// to its best Online && CanRelay stepping-stone neighbors (up to 2), keeping
	// leaf -> relay -> relay -> leaf paths within the client's 4-hop budget.
	type relayNeighbor struct {
		idx  int
		cost float64
	}
	adjRelays := make([][]relayNeighbor, n)
	for k, cost := range bestEdge {
		u, v := k[0], k[1]
		if peers[v].CanRelay {
			adjRelays[u] = append(adjRelays[u], relayNeighbor{idx: v, cost: cost})
		}
		if peers[u].CanRelay {
			adjRelays[v] = append(adjRelays[v], relayNeighbor{idx: u, cost: cost})
		}
	}
	const maxEssentialRelaysPerLeaf = 2
	for i := range peers {
		if !peers[i].Online || len(adjRelays[i]) == 0 {
			continue
		}
		slices.SortFunc(adjRelays[i], func(a, b relayNeighbor) int {
			if c := cmp.Compare(a.cost, b.cost); c != 0 {
				return c
			}
			return cmp.Compare(a.idx, b.idx)
		})
		added := 0
		for _, rn := range adjRelays[i] {
			k := edgeKey(i, rn.idx)
			if !essential[k] {
				essential[k] = true
			}
			parent[find(i)] = find(rn.idx)
			added++
			if added >= maxEssentialRelaysPerLeaf {
				break
			}
		}
	}

	// Phase 3: Preserve hop-constrained shortcuts so pairs reachable within the
	// client's MaxMeshHops (4) budget in the full online graph remain reachable
	// within <=4 hops after trimming (e.g. a slow direct relay shortcut over a
	// 5+ hop low-cost relay chain).
	essentialAdj := make([][]int, n)
	addEssentialEdge := func(u, v int) {
		k := edgeKey(u, v)
		if essential[k] {
			return
		}
		essential[k] = true
		essentialAdj[u] = append(essentialAdj[u], v)
		essentialAdj[v] = append(essentialAdj[v], u)
	}
	for k := range essential {
		essentialAdj[k[0]] = append(essentialAdj[k[0]], k[1])
		essentialAdj[k[1]] = append(essentialAdj[k[1]], k[0])
	}

	// Check shortest valid relay-transit hop distance in essentialAdj:
	// intermediate nodes (neither src nor dst) must be Online && CanRelay.
	withinValidHops := func(src, dst, maxHops int) bool {
		if src == dst {
			return true
		}
		type qItem struct {
			node int
			dist int
		}
		visited := make([]bool, n)
		visited[src] = true
		queue := []qItem{{node: src, dist: 0}}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			if cur.dist >= maxHops {
				continue
			}
			for _, nxt := range essentialAdj[cur.node] {
				if nxt == dst {
					return true
				}
				if visited[nxt] || !peers[nxt].Online || !peers[nxt].CanRelay {
					continue
				}
				visited[nxt] = true
				queue = append(queue, qItem{node: nxt, dist: cur.dist + 1})
			}
		}
		return false
	}

	// 3a: Relay-to-relay shortcuts needed to keep leaf->relay->...->relay->leaf <= 4 hops
	// require relay-backbone distance <= 2 hops between connected relays.
	for _, e := range relayEdges {
		if essential[edgeKey(e.u, e.v)] {
			continue
		}
		if !withinValidHops(e.u, e.v, 2) {
			addEssentialEdge(e.u, e.v)
		}
	}

	// 3b: Remaining online edges (leaf-to-relay <= 3 hops, leaf-to-leaf <= 4 hops)
	// and direct online components with no relay peers.
	otherEdges := make([]edge, 0, len(bestEdge))
	for k, cost := range bestEdge {
		if essential[k] {
			continue
		}
		if peers[k[0]].CanRelay && peers[k[1]].CanRelay {
			continue
		}
		otherEdges = append(otherEdges, edge{u: k[0], v: k[1], cost: cost})
	}
	slices.SortFunc(otherEdges, func(a, b edge) int {
		if c := cmp.Compare(a.cost, b.cost); c != 0 {
			return c
		}
		if c := cmp.Compare(a.u, b.u); c != 0 {
			return c
		}
		return cmp.Compare(a.v, b.v)
	})
	for _, e := range otherEdges {
		maxHops := 4
		if peers[e.u].CanRelay || peers[e.v].CanRelay {
			maxHops = 3
		}
		if !withinValidHops(e.u, e.v, maxHops) {
			addEssentialEdge(e.u, e.v)
		}
	}
	return essential
}

// trimPeersToBudget ensures the JSON encoding of peers stays within budget so
// RegisterResponse and MapStreamEvent never exceed types.MaxControlMessageBytes.
// It preserves all peers and keeps Minimum Spanning Forest bridge links first
// when trimming redundant dynamic Links, then excess Endpoints if still needed.
func trimPeersToBudget(peers []types.PeerNode, budget int) []types.PeerNode {
	if len(peers) == 0 || budget <= 0 {
		return peers
	}
	if raw, err := json.Marshal(peers); err == nil && len(raw) <= budget {
		return peers
	}

	idxByKey := make(map[types.PublicKey]int, len(peers))
	for i, p := range peers {
		idxByKey[p.NodeKey] = i
	}
	essential := essentialMeshEdges(peers)
	isEssential := func(i int, target types.PublicKey) bool {
		j, ok := idxByKey[target]
		if !ok || j == i {
			return false
		}
		u, v := i, j
		if u > v {
			u, v = v, u
		}
		return essential[[2]int{u, v}]
	}

	trimmed := make([]types.PeerNode, len(peers))
	essentialCount := make([]int, len(peers))
	maxExtraLinks := 0
	for i, p := range peers {
		trimmed[i] = p
		if len(p.Links) > 0 {
			links := slices.Clone(p.Links)
			slices.SortFunc(links, func(a, b types.PeerLink) int {
				ea, eb := isEssential(i, a.Target), isEssential(i, b.Target)
				if ea != eb {
					if ea {
						return -1
					}
					return 1
				}
				return cmp.Compare(a.EffectiveCostMs(), b.EffectiveCostMs())
			})
			ec := 0
			for ec < len(links) && isEssential(i, links[ec].Target) {
				ec++
			}
			essentialCount[i] = ec
			if extra := len(links) - ec; extra > maxExtraLinks {
				maxExtraLinks = extra
			}
			trimmed[i].Links = links
		}
	}

	// Stage 1a: progressively trim non-essential links while preserving all MST bridge links.
	for capExtra := maxExtraLinks / 2; ; capExtra /= 2 {
		for i := range trimmed {
			limit := essentialCount[i] + capExtra
			if len(trimmed[i].Links) > limit {
				if limit == 0 {
					trimmed[i].Links = nil
				} else {
					trimmed[i].Links = trimmed[i].Links[:limit]
				}
			}
		}
		if raw, err := json.Marshal(trimmed); err == nil && len(raw) <= budget {
			return trimmed
		}
		if capExtra == 0 {
			break
		}
	}

	// Stage 1b: only if even the pure spanning tree exceeds budget, trim remaining links.
	maxRemaining := 0
	for i := range trimmed {
		if len(trimmed[i].Links) > maxRemaining {
			maxRemaining = len(trimmed[i].Links)
		}
	}
	for capLinks := maxRemaining / 2; maxRemaining > 0; capLinks /= 2 {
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
	draining := s.liveStreams - len(s.subscribers)
	if s.nodeLiveStreams[sn.Node.ID] >= maxLiveStreamsPerNode {
		s.subMu.Unlock()
		writeError(w, http.StatusServiceUnavailable, "too many concurrent map streams for node")
		return
	}
	if replacing {
		if draining >= s.drainingStreamLimit() {
			s.subMu.Unlock()
			writeError(w, http.StatusServiceUnavailable, "too many draining map streams")
			return
		}
	} else if len(s.subscribers) >= s.mapStreamLimit() || s.liveStreams >= s.mapStreamLimit()+s.drainingStreamLimit() {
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
