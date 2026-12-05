package mesh

import (
	"container/heap"
	"maps"
	"math"
	"slices"
	"sync/atomic"

	"github.com/ackwrap/acktier/pkg/types"
)

const (
	MaxMeshHops    = 4
	HopPenaltyMs   = 1.5  // Per-hop transit overhead penalty in ms
	DefaultLinkRTT = 10.0 // Fallback RTT in ms if verified link has 0ms sample
)

// Route describes the computed optimal multi-hop or direct mesh path to a destination peer.
type Route struct {
	Destination   types.PublicKey   `json:"destination"`
	NextHop       types.PublicKey   `json:"nextHop"`
	Hops          []types.PublicKey `json:"hops"` // Excluding Self, ending at Destination (len=1 is direct, len>=2 is peer-relay)
	TotalCostMs   float64           `json:"totalCostMs"`
	IsPeerRelayed bool              `json:"isPeerRelayed"`
}

type edge struct {
	to     types.PublicKey
	costMs float64
}

// Router computes loop-free shortest-delay multi-hop routes across CanRelay-enabled mesh peers using Dijkstra.
type Router struct {
	selfKey types.PublicKey
	current atomic.Pointer[routeSnapshot]
}

type routeSnapshot struct {
	routes      map[types.PublicKey]Route
	relayRoutes map[types.PublicKey]Route // Best stepping-stone route with len(Hops) >= 2
	names       map[types.PublicKey]string
	pinned      map[types.PublicKey]Route
	protocols   map[linkDirection]types.TransportProto
}

type linkDirection struct{ from, to types.PublicKey }

func NewRouter(selfKey types.PublicKey) *Router {
	return &Router{selfKey: selfKey}
}

// Recompute rebuilds the link-state graph from self's live direct links and peers' advertised PeerLinks,
// then runs bounded-hop Dijkstra to find the minimum-latency path to every peer.
func (r *Router) Recompute(selfDirect []types.PeerLink, peers []types.PeerNode) {
	r.RecomputeWithPins(selfDirect, peers, nil)
}

// RecomputeWithPins also calculates routes whose first hop must be the
// configured relay for that destination.
func (r *Router) RecomputeWithPins(selfDirect []types.PeerLink, peers []types.PeerNode, pins map[types.PublicKey]types.PublicKey) {
	adj := make(map[types.PublicKey][]edge, len(peers)+1)
	canTransit := make(map[types.PublicKey]bool, len(peers))
	names := make(map[types.PublicKey]string, len(peers))
	protocols := make(map[linkDirection]types.TransportProto)

	peerOnline := make(map[types.PublicKey]bool, len(peers))
	for _, p := range peers {
		names[p.NodeKey] = p.Name
		if p.Online {
			peerOnline[p.NodeKey] = true
			if p.CanRelay {
				canTransit[p.NodeKey] = true
			}
		}
	}

	addDirectedEdge := func(u, v types.PublicKey, rttMs float64) {
		if u == v || u.IsZero() || v.IsZero() {
			return
		}
		if rttMs <= 0 {
			rttMs = DefaultLinkRTT
		}
		// Deduplicate / keep minimum cost edge
		list := adj[u]
		for i := range list {
			if list[i].to == v {
				if rttMs < list[i].costMs {
					list[i].costMs = rttMs
				}
				return
			}
		}
		adj[u] = append(adj[u], edge{to: v, costMs: rttMs})
	}

	// Build lookup of peer-reported cost back to Self so asymmetric uncalibrated links inherit known path loss!
	peerCostToSelf := make(map[types.PublicKey]float64)
	for _, p := range peers {
		if !p.Online {
			continue
		}
		for _, lk := range p.Links {
			if lk.Target == r.selfKey {
				peerCostToSelf[p.NodeKey] = lk.EffectiveCostMs()
			}
		}
	}

	// 1. Add Self's live verified direct links (weighted by max of Self & Peer quality-adjusted cost!)
	for _, lk := range selfDirect {
		if peerOnline[lk.Target] {
			cost := lk.EffectiveCostMs()
			if revCost := peerCostToSelf[lk.Target]; revCost > cost {
				cost = revCost
			}
			addDirectedEdge(r.selfKey, lk.Target, cost)
		}
	}

	// 2. Add peer-to-peer links from online peers
	// Note: If peer U (CanRelay) reports a link to V, or V reports a link to U (where U is CanRelay),
	// treat verified L4/L7 tunnels as bidirectional symmetric links when one side hasn't flushed heartbeat yet.
	for _, p := range peers {
		if !p.Online {
			continue
		}
		for _, lk := range p.Links {
			if lk.Target != r.selfKey && !peerOnline[lk.Target] {
				continue
			}
			cost := lk.EffectiveCostMs()
			addDirectedEdge(p.NodeKey, lk.Target, cost)
			if lk.Proto.Valid() {
				protocols[linkDirection{p.NodeKey, lk.Target}] = lk.Proto
			}
			// Never let a remote peer's report forge or override Self's own outbound direct link measurement!
			if lk.Target != r.selfKey {
				addDirectedEdge(lk.Target, p.NodeKey, cost)
			}
		}
	}

	computed, computedRelay := shortestRoutes(r.selfKey, dijkstraItem{node: r.selfKey}, adj, canTransit)
	pinned := make(map[types.PublicKey]Route, len(pins))
	byRelay := make(map[types.PublicKey]map[types.PublicKey]Route)
	for destination, relay := range pins {
		if !canTransit[relay] || destination == relay {
			continue
		}
		routes, found := byRelay[relay]
		if !found {
			for _, link := range adj[r.selfKey] {
				if link.to == relay {
					_, routes = shortestRoutes(r.selfKey, dijkstraItem{
						node: relay, cost: link.costMs, path: []types.PublicKey{relay},
					}, adj, canTransit)
					break
				}
			}
			byRelay[relay] = routes
		}
		if route, ok := routes[destination]; ok {
			pinned[destination] = route
		}
	}
	r.current.Store(&routeSnapshot{
		routes: computed, relayRoutes: computedRelay, names: names,
		pinned: pinned, protocols: protocols,
	})
}

func shortestRoutes(self types.PublicKey, start dijkstraItem, adj map[types.PublicKey][]edge, canTransit map[types.PublicKey]bool) (map[types.PublicKey]Route, map[types.PublicKey]Route) {
	type stateKey struct {
		node types.PublicKey
		hops int
	}
	bestDist := make(map[types.PublicKey]float64, len(adj))
	bestPath := make(map[types.PublicKey][]types.PublicKey, len(adj))
	bestRelayDist := make(map[types.PublicKey]float64, len(adj))
	bestRelayPath := make(map[types.PublicKey][]types.PublicKey, len(adj))
	bestDist[start.node] = start.cost

	pq := &dijkstraHeap{start}
	heap.Init(pq)

	visitedAtHop := make(map[stateKey]float64)

	for pq.Len() > 0 {
		cur := heap.Pop(pq).(dijkstraItem)
		if len(cur.path) >= MaxMeshHops {
			continue
		}
		// Only Self or CanRelay peers may forward traffic to a further hop!
		if cur.node != self && !canTransit[cur.node] {
			continue
		}

		for _, e := range adj[cur.node] {
			if e.to == self || containsKey(cur.path, e.to) {
				continue
			}
			nextHops := len(cur.path) + 1
			penalty := 0.0
			if nextHops > 1 {
				penalty = HopPenaltyMs
			}
			newCost := cur.cost + e.costMs + penalty

			sk := stateKey{node: e.to, hops: nextHops}
			if prev, seen := visitedAtHop[sk]; seen && prev <= newCost {
				continue
			}
			visitedAtHop[sk] = newCost

			newPath := make([]types.PublicKey, nextHops)
			copy(newPath, cur.path)
			newPath[nextHops-1] = e.to

			if prevBest, ok := bestDist[e.to]; !ok || newCost < prevBest {
				bestDist[e.to] = newCost
				bestPath[e.to] = newPath
			}
			if nextHops >= 2 {
				if prevRelayBest, ok := bestRelayDist[e.to]; !ok || newCost < prevRelayBest {
					bestRelayDist[e.to] = newCost
					bestRelayPath[e.to] = newPath
				}
			}

			if nextHops < MaxMeshHops && canTransit[e.to] {
				heap.Push(pq, dijkstraItem{
					node: e.to,
					cost: newCost,
					path: newPath,
				})
			}
		}
	}

	computed := make(map[types.PublicKey]Route, len(bestPath))
	for dst, path := range bestPath {
		if len(path) == 0 {
			continue
		}
		computed[dst] = Route{
			Destination:   dst,
			NextHop:       path[0],
			Hops:          path,
			TotalCostMs:   math.Round(bestDist[dst]*100) / 100,
			IsPeerRelayed: len(path) > 1,
		}
	}

	computedRelay := make(map[types.PublicKey]Route, len(bestRelayPath))
	for dst, path := range bestRelayPath {
		if len(path) >= 2 {
			computedRelay[dst] = Route{
				Destination:   dst,
				NextHop:       path[0],
				Hops:          path,
				TotalCostMs:   math.Round(bestRelayDist[dst]*100) / 100,
				IsPeerRelayed: true,
			}
		}
	}

	return computed, computedRelay
}

// Lookup returns the optimal computed route to dst (direct or multi-hop peer relay).
// The returned Hops slice is read-only.
func (r *Router) Lookup(dst types.PublicKey) (Route, bool) {
	snapshot := r.current.Load()
	if snapshot == nil {
		return Route{}, false
	}
	rt, ok := snapshot.routes[dst]
	return rt, ok
}

// LookupRelay returns the lowest-cost multi-hop Peer-Relay stepping-stone route (len(Hops) >= 2) to dst.
// The returned Hops slice is read-only.
func (r *Router) LookupRelay(dst types.PublicKey) (Route, bool) {
	snapshot := r.current.Load()
	if snapshot == nil {
		return Route{}, false
	}
	rt, ok := snapshot.relayRoutes[dst]
	return rt, ok
}

// LookupVia reports a computed route whose first hop is the selected transit peer.
func (r *Router) LookupVia(dst, relay types.PublicKey) (Route, bool) {
	snapshot := r.current.Load()
	if snapshot == nil {
		return Route{}, false
	}
	rt, ok := snapshot.pinned[dst]
	return rt, ok && rt.NextHop == relay
}

// LinkProtocol returns the reported outbound protocol, never an inferred reverse link.
func (r *Router) LinkProtocol(from, to types.PublicKey) types.TransportProto {
	if snapshot := r.current.Load(); snapshot != nil {
		return snapshot.protocols[linkDirection{from, to}]
	}
	return ""
}

// AllRoutes returns a snapshot of all computed mesh routes and node display names.
func (r *Router) AllRoutes() ([]Route, map[types.PublicKey]string) {
	snapshot := r.current.Load()
	if snapshot == nil {
		return []Route{}, map[types.PublicKey]string{}
	}
	out := make([]Route, 0, len(snapshot.routes))
	for _, rt := range snapshot.routes {
		rt.Hops = slices.Clone(rt.Hops)
		out = append(out, rt)
	}
	return out, maps.Clone(snapshot.names)
}

func containsKey(list []types.PublicKey, target types.PublicKey) bool {
	for _, k := range list {
		if k == target {
			return true
		}
	}
	return false
}

type dijkstraItem struct {
	node types.PublicKey
	cost float64
	path []types.PublicKey
}

type dijkstraHeap []dijkstraItem

func (h dijkstraHeap) Len() int           { return len(h) }
func (h dijkstraHeap) Less(i, j int) bool { return h[i].cost < h[j].cost }
func (h dijkstraHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *dijkstraHeap) Push(x any)        { *h = append(*h, x.(dijkstraItem)) }
func (h *dijkstraHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
}
