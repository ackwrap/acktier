package control

import (
	"cmp"
	"encoding/json"
	"slices"

	"github.com/ackwrap/acktier/internal/daemon/mesh"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	meshEdgeNonEssential = 0
	meshEdgeCore         = 1 // Relay MSF, leaf->relay attachment, relay shortcuts, and multi-hop <=4-hop repairs
	meshEdgeDirectLeaf   = 2 // Direct leaf-to-leaf edge with no <=4-hop relay alternative
)

// essentialMeshEdges classifies online edges by routing priority under the
// client router's exact constraints (Online peers only, transit hops must have
// CanRelay=true, total path length <= mesh.MaxMeshHops).
//
// Phases 1–3 build a fast initial essential set (relay MSF, leaf attachments,
// and single-edge shortcut pre-screen). Phase 4 compares end-to-end <=4-hop
// reachability between the full online graph and the essential graph and
// restores missing edges along any broken <=4-hop path (catching cases where
// two adjacent shortcuts each pass a single-edge check individually but push
// end-to-end paths over 4 hops when both are dropped).
func essentialMeshEdges(peers []types.PeerNode) map[[2]int]int {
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

	// Collect lowest-cost edges between Online peers, plus live links from Online
	// relays to known non-revoked peers (peer-witnessed destinations whose control
	// stream to the center is temporarily offline).
	bestEdge := make(map[[2]int]float64)
	for i, p := range peers {
		if !p.Online {
			continue
		}
		for _, lk := range p.Links {
			j, ok := idxByKey[lk.Target]
			if !ok || j == i || (!peers[j].Online && (!p.CanRelay || peers[j].KeyRevoked)) {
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

	tier := make(map[[2]int]int, n*2)
	essentialAdj := make([][]int, n)
	addEssentialEdge := func(u, v, t int) {
		k := edgeKey(u, v)
		if prev := tier[k]; prev != 0 {
			if t < prev {
				tier[k] = t
			}
			return
		}
		tier[k] = t
		essentialAdj[u] = append(essentialAdj[u], v)
		essentialAdj[v] = append(essentialAdj[v], u)
	}

	// Phase 1: Minimum Spanning Forest strictly across Online && CanRelay peers.
	relayEdges := make([]edge, 0, len(bestEdge))
	for k, cost := range bestEdge {
		if peers[k[0]].Online && peers[k[1]].Online && peers[k[0]].CanRelay && peers[k[1]].CanRelay {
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
			addEssentialEdge(e.u, e.v, meshEdgeCore)
		}
	}

	// Phase 2: Attach every Online peer to its best Online && CanRelay neighbors (up to 2).
	type neighborCost struct {
		idx  int
		cost float64
	}
	adjRelays := make([][]neighborCost, n)
	fullAdjCost := make([][]neighborCost, n)
	for k, cost := range bestEdge {
		u, v := k[0], k[1]
		fullAdjCost[u] = append(fullAdjCost[u], neighborCost{idx: v, cost: cost})
		fullAdjCost[v] = append(fullAdjCost[v], neighborCost{idx: u, cost: cost})
		if peers[v].Online && peers[v].CanRelay {
			adjRelays[u] = append(adjRelays[u], neighborCost{idx: v, cost: cost})
		}
		if peers[u].Online && peers[u].CanRelay {
			adjRelays[v] = append(adjRelays[v], neighborCost{idx: u, cost: cost})
		}
	}
	const maxEssentialRelaysPerLeaf = 2
	for i := range peers {
		if len(adjRelays[i]) == 0 || (!peers[i].Online && peers[i].KeyRevoked) {
			continue
		}
		slices.SortFunc(adjRelays[i], func(a, b neighborCost) int {
			if c := cmp.Compare(a.cost, b.cost); c != 0 {
				return c
			}
			return cmp.Compare(a.idx, b.idx)
		})
		added := 0
		for _, rn := range adjRelays[i] {
			addEssentialEdge(i, rn.idx, meshEdgeCore)
			parent[find(i)] = find(rn.idx)
			added++
			if added >= maxEssentialRelaysPerLeaf {
				break
			}
		}
	}

	// Phase 3: Fast single-edge shortcut pre-screen for relay-relay and leaf-relay edges.
	for _, e := range relayEdges {
		if tier[edgeKey(e.u, e.v)] != 0 {
			continue
		}
		if !withinValidMeshHops(essentialAdj, peers, e.u, e.v, 2) {
			addEssentialEdge(e.u, e.v, meshEdgeCore)
		}
	}
	leafRelayEdges := make([]edge, 0)
	directLeafEdges := make([]edge, 0)
	for k, cost := range bestEdge {
		if tier[k] != 0 || (peers[k[0]].CanRelay && peers[k[1]].CanRelay) {
			continue
		}
		if peers[k[0]].CanRelay || peers[k[1]].CanRelay {
			leafRelayEdges = append(leafRelayEdges, edge{u: k[0], v: k[1], cost: cost})
		} else {
			directLeafEdges = append(directLeafEdges, edge{u: k[0], v: k[1], cost: cost})
		}
	}
	sortEdges := func(es []edge) {
		slices.SortFunc(es, func(a, b edge) int {
			if c := cmp.Compare(a.cost, b.cost); c != 0 {
				return c
			}
			if c := cmp.Compare(a.u, b.u); c != 0 {
				return c
			}
			return cmp.Compare(a.v, b.v)
		})
	}
	sortEdges(leafRelayEdges)
	for _, e := range leafRelayEdges {
		if !withinValidMeshHops(essentialAdj, peers, e.u, e.v, mesh.MaxMeshHops-1) {
			addEssentialEdge(e.u, e.v, meshEdgeCore)
		}
	}

	// Phase 4: End-to-end <=MaxMeshHops reachability audit and repair across all
	// online nodes that can participate in multi-hop relay paths.
	// Compares full-graph <=4-hop reachability against essentialAdj, restoring
	// missing edges along shortest valid paths into meshEdgeCore.
	fullAdj := make([][]int, n)
	for i := range fullAdjCost {
		slices.SortFunc(fullAdjCost[i], func(a, b neighborCost) int {
			if c := cmp.Compare(a.cost, b.cost); c != 0 {
				return c
			}
			return cmp.Compare(a.idx, b.idx)
		})
		fullAdj[i] = make([]int, len(fullAdjCost[i]))
		for j, nb := range fullAdjCost[i] {
			fullAdj[i][j] = nb.idx
		}
	}

	type brokenPair struct {
		dst  int
		dist int
	}
	for src := 0; src < n; src++ {
		if !peers[src].Online || (!peers[src].CanRelay && len(adjRelays[src]) == 0) {
			continue
		}
		fullDist, fullParent := boundedMeshBFS(fullAdj, peers, src, mesh.MaxMeshHops)
		keptDist, _ := boundedMeshBFS(essentialAdj, peers, src, mesh.MaxMeshHops)

		var broken []brokenPair
		for dst := src + 1; dst < n; dst++ {
			if fullDist[dst] >= 2 && keptDist[dst] < 0 {
				broken = append(broken, brokenPair{dst: dst, dist: fullDist[dst]})
			}
		}
		if len(broken) == 0 {
			continue
		}
		slices.SortFunc(broken, func(a, b brokenPair) int {
			if c := cmp.Compare(a.dist, b.dist); c != 0 {
				return c
			}
			return cmp.Compare(a.dst, b.dst)
		})
		for _, bp := range broken {
			if withinValidMeshHops(essentialAdj, peers, src, bp.dst, mesh.MaxMeshHops) {
				continue
			}
			for cur := bp.dst; cur != src && cur >= 0; cur = fullParent[cur] {
				prev := fullParent[cur]
				if prev < 0 {
					break
				}
				addEssentialEdge(prev, cur, meshEdgeCore)
			}
		}
	}

	// Phase 5: Direct leaf-to-leaf edges with no <=4-hop relay backup.
	// Keep spanning forest connectivity as meshEdgeCore, and extra uncovered
	// leaf-to-leaf direct edges as meshEdgeDirectLeaf (preserved ahead of redundant
	// links, but dropped before core relay paths if a dense leaf clique exceeds budget).
	sortEdges(directLeafEdges)
	for _, e := range directLeafEdges {
		if withinValidMeshHops(essentialAdj, peers, e.u, e.v, mesh.MaxMeshHops) {
			continue
		}
		ru, rv := find(e.u), find(e.v)
		if ru != rv {
			parent[ru] = rv
			addEssentialEdge(e.u, e.v, meshEdgeCore)
		} else {
			addEssentialEdge(e.u, e.v, meshEdgeDirectLeaf)
		}
	}
	return tier
}

// boundedMeshBFS computes shortest valid hop distances (<= maxHops) from src under
// mesh.Router's exact transit rule: intermediate hops must be Online && CanRelay.
func boundedMeshBFS(adj [][]int, peers []types.PeerNode, src, maxHops int) (dist []int, parent []int) {
	n := len(peers)
	dist = make([]int, n)
	parent = make([]int, n)
	for i := range dist {
		dist[i] = -1
		parent[i] = -1
	}
	dist[src] = 0
	queue := make([]int, 0, min(n, 32))
	queue = append(queue, src)
	for head := 0; head < len(queue); head++ {
		u := queue[head]
		du := dist[u]
		if du >= maxHops {
			continue
		}
		if u != src && !peers[u].CanRelay {
			continue
		}
		for _, v := range adj[u] {
			if dist[v] != -1 || !peers[v].Online {
				continue
			}
			dist[v] = du + 1
			parent[v] = u
			queue = append(queue, v)
		}
	}
	return dist, parent
}

func withinValidMeshHops(adj [][]int, peers []types.PeerNode, src, dst, maxHops int) bool {
	if src == dst {
		return true
	}
	type qItem struct {
		node int
		dist int
	}
	visited := make([]bool, len(peers))
	visited[src] = true
	queue := []qItem{{node: src, dist: 0}}
	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		if cur.dist >= maxHops {
			continue
		}
		for _, nxt := range adj[cur.node] {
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

// trimPeersToBudget ensures the JSON encoding of peers stays within budget so
// RegisterResponse and MapStreamEvent never exceed types.MaxControlMessageBytes.
// It trims redundant links first, then excess direct leaf-leaf edges, preserving
// core relay bridges and end-to-end <=4-hop Mesh paths within the 4 MiB hard cap.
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
	tiers := essentialMeshEdges(peers)
	linkRank := func(i int, target types.PublicKey) int {
		j, ok := idxByKey[target]
		if !ok || j == i {
			return 2
		}
		u, v := i, j
		if u > v {
			u, v = v, u
		}
		switch tiers[[2]int{u, v}] {
		case meshEdgeCore:
			return 0
		case meshEdgeDirectLeaf:
			return 1
		default:
			return 2
		}
	}

	trimmed := make([]types.PeerNode, len(peers))
	coreCount := make([]int, len(peers))
	essentialCount := make([]int, len(peers))
	maxExtraLinks := 0
	maxDirectLeaf := 0
	for i, p := range peers {
		trimmed[i] = p
		if len(p.Links) > 0 {
			links := slices.Clone(p.Links)
			slices.SortFunc(links, func(a, b types.PeerLink) int {
				if c := cmp.Compare(linkRank(i, a.Target), linkRank(i, b.Target)); c != 0 {
					return c
				}
				return cmp.Compare(a.EffectiveCostMs(), b.EffectiveCostMs())
			})
			cc := 0
			for cc < len(links) && linkRank(i, links[cc].Target) == 0 {
				cc++
			}
			ec := cc
			for ec < len(links) && linkRank(i, links[ec].Target) <= 1 {
				ec++
			}
			coreCount[i] = cc
			essentialCount[i] = ec
			if extra := len(links) - ec; extra > maxExtraLinks {
				maxExtraLinks = extra
			}
			if dl := ec - cc; dl > maxDirectLeaf {
				maxDirectLeaf = dl
			}
			trimmed[i].Links = links
		}
	}

	// Stage 1a: trim redundant non-essential links while preserving all core + direct-leaf links.
	for capExtra := maxExtraLinks / 2; maxExtraLinks > 0; capExtra /= 2 {
		for i := range trimmed {
			limit := essentialCount[i] + capExtra
			if len(trimmed[i].Links) > limit {
				if limit == 0 {
					trimmed[i].Links = []types.PeerLink{}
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

	// Stage 1b: if dense direct leaf-leaf cliques still exceed budget, trim excess direct
	// leaf-leaf edges while preserving 100% of core relay & <=4-hop multi-hop paths.
	for capDL := maxDirectLeaf / 2; maxDirectLeaf > 0; capDL /= 2 {
		for i := range trimmed {
			limit := coreCount[i] + capDL
			if len(trimmed[i].Links) > limit {
				if limit == 0 {
					trimmed[i].Links = []types.PeerLink{}
				} else {
					trimmed[i].Links = trimmed[i].Links[:limit]
				}
			}
		}
		if raw, err := json.Marshal(trimmed); err == nil && len(raw) <= budget {
			return trimmed
		}
		if capDL == 0 {
			break
		}
	}

	// Stage 1c: only if even the core set exceeds budget, trim remaining links,
	// then restore missing <=4-hop paths greedily within the remaining byte headroom.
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
					trimmed[i].Links = []types.PeerLink{}
				} else {
					trimmed[i].Links = trimmed[i].Links[:capLinks]
				}
			}
		}
		if raw, err := json.Marshal(trimmed); err == nil && len(raw) <= budget {
			return restoreReachableLinksWithinBudget(peers, trimmed, idxByKey, len(raw), budget)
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

// restoreReachableLinksWithinBudget runs only when Stage 1c had to cut into the
// core link set; it restores missing edges for broken <=4-hop end-to-end paths
// using O(1) incremental link byte accounting and a single final JSON budget check.
func restoreReachableLinksWithinBudget(fullPeers, trimmed []types.PeerNode, idxByKey map[types.PublicKey]int, curBytes, budget int) []types.PeerNode {
	const minLinkBytes = 64
	if curBytes+minLinkBytes > budget {
		return trimmed
	}
	n := len(fullPeers)
	buildAdj := func(src []types.PeerNode) [][]int {
		adj := make([][]int, n)
		seen := make(map[[2]int]bool)
		add := func(u, v int) {
			k := [2]int{u, v}
			if !seen[k] {
				seen[k] = true
				adj[u] = append(adj[u], v)
			}
		}
		for i, p := range src {
			if !p.Online {
				continue
			}
			for _, lk := range p.Links {
				j, ok := idxByKey[lk.Target]
				if !ok || j == i || !src[j].Online {
					continue
				}
				add(i, j)
				if src[j].Links == nil {
					add(j, i)
				}
			}
		}
		return adj
	}

	fullAdj := buildAdj(fullPeers)
	keptAdj := buildAdj(trimmed)

	findOrigLink := func(u, v int) (int, types.PeerLink, bool) {
		for _, lk := range fullPeers[u].Links {
			if lk.Target == fullPeers[v].NodeKey {
				return u, lk, true
			}
		}
		if fullPeers[u].Links == nil {
			for _, lk := range fullPeers[v].Links {
				if lk.Target == fullPeers[u].NodeKey {
					return v, lk, true
				}
			}
		}
		return 0, types.PeerLink{}, false
	}
	hasLink := func(owner int, target types.PublicKey) bool {
		for _, lk := range trimmed[owner].Links {
			if lk.Target == target {
				return true
			}
		}
		return false
	}

	type addedEntry struct {
		owner int
	}
	var allAdded []addedEntry

	for src := 0; src < n && curBytes+minLinkBytes <= budget; src++ {
		if !fullPeers[src].Online || len(fullAdj[src]) == 0 {
			continue
		}
		fullDist, fullParent := boundedMeshBFS(fullAdj, fullPeers, src, mesh.MaxMeshHops)
		keptDist, _ := boundedMeshBFS(keptAdj, fullPeers, src, mesh.MaxMeshHops)
		for dst := 0; dst < n && curBytes+minLinkBytes <= budget; dst++ {
			if fullDist[dst] <= 0 || keptDist[dst] >= 0 {
				continue
			}
			if withinValidMeshHops(keptAdj, fullPeers, src, dst, mesh.MaxMeshHops) {
				continue
			}
			type step struct {
				owner int
				lk    types.PeerLink
				to    int
				bytes int
			}
			var steps []step
			pathBytes := 0
			for cur := dst; cur != src && cur >= 0; cur = fullParent[cur] {
				prev := fullParent[cur]
				if prev < 0 {
					break
				}
				owner, lk, ok := findOrigLink(prev, cur)
				if !ok || hasLink(owner, lk.Target) {
					continue
				}
				encoded, err := json.Marshal(lk)
				if err != nil {
					continue
				}
				// Include JSON separator + empty-slice field overhead cushion.
				est := len(encoded) + 16
				steps = append(steps, step{owner: owner, lk: lk, to: idxByKey[lk.Target], bytes: est})
				pathBytes += est
			}
			if len(steps) == 0 || curBytes+pathBytes > budget {
				continue
			}
			for _, st := range steps {
				trimmed[st.owner].Links = append(trimmed[st.owner].Links, st.lk)
				keptAdj[st.owner] = append(keptAdj[st.owner], st.to)
				if trimmed[st.to].Links == nil {
					keptAdj[st.to] = append(keptAdj[st.to], st.owner)
				}
				allAdded = append(allAdded, addedEntry{owner: st.owner})
			}
			curBytes += pathBytes
		}
	}

	// Single final exact-budget guard: revert tail additions only if exact JSON ever exceeded budget.
	if len(allAdded) > 0 {
		for len(allAdded) > 0 {
			if raw, err := json.Marshal(trimmed); err == nil && len(raw) <= budget {
				break
			}
			last := allAdded[len(allAdded)-1]
			allAdded = allAdded[:len(allAdded)-1]
			trimmed[last.owner].Links = trimmed[last.owner].Links[:len(trimmed[last.owner].Links)-1]
		}
	}
	return trimmed
}
