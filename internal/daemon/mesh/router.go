package mesh

import (
	"bytes"
	"cmp"
	"container/heap"
	"maps"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

const (
	MaxMeshHops    = 4
	HopPenaltyMs   = 1.5  // Per-hop transit overhead penalty in ms
	DefaultLinkRTT = 10.0 // Fallback RTT in ms if verified link has 0ms sample

	costTieEpsilon = 1e-4

	// Anti-flap hysteresis parameters for healthy incumbent routes.
	routeSwitchMinMarginMs   = 8.0
	routeSwitchRelMargin     = 0.15
	routeHoldDownDuration    = 12 * time.Second
	routeChallengerWins      = 2
	routeChallengerMinGap    = 900 * time.Millisecond
	routeSevereGapAbsMs      = 50.0
	routeSevereGapRatio      = 1.8
	routeDramaticShortcutMs  = 25.0
	routeDramaticShortcutMul = 2.5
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

// Router computes loop-free, hysteresis-stabilized multi-hop routes across CanRelay-enabled mesh peers.
type Router struct {
	selfKey types.PublicKey
	nowFn   func() time.Time
	current atomic.Pointer[routeSnapshot]

	mu               sync.Mutex
	incumbents       map[types.PublicKey]*incumbentRouteState
	relayIncumbents  map[types.PublicKey]*incumbentRouteState
	pinnedIncumbents map[linkDirection]*incumbentRouteState
}

type incumbentRouteState struct {
	hops            []types.PublicKey
	switchedAt      time.Time
	challengerHops  []types.PublicKey
	challengerWins  int
	lastChallengerT time.Time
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
	return NewRouterWithClock(selfKey, time.Now)
}

func NewRouterWithClock(selfKey types.PublicKey, nowFn func() time.Time) *Router {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Router{
		selfKey:          selfKey,
		nowFn:            nowFn,
		incumbents:       make(map[types.PublicKey]*incumbentRouteState),
		relayIncumbents:  make(map[types.PublicKey]*incumbentRouteState),
		pinnedIncumbents: make(map[linkDirection]*incumbentRouteState),
	}
}

// Recompute rebuilds the link-state graph from self's live direct links and peers' advertised PeerLinks,
// then runs bounded-hop Dijkstra and stabilizes route transitions against jitter and load oscillation.
func (r *Router) Recompute(selfDirect []types.PeerLink, peers []types.PeerNode) {
	r.RecomputeWithPins(selfDirect, peers, nil)
}

// RecomputeWithPins also calculates routes whose first hop must be the
// configured relay for that destination.
func (r *Router) RecomputeWithPins(selfDirect []types.PeerLink, peers []types.PeerNode, pins map[types.PublicKey]types.PublicKey) {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.nowFn()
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

	// Collect directional costs reported by each online peer (keeping min only among parallel links from the same reporter).
	reported := make(map[linkDirection]float64)
	for _, p := range peers {
		if !p.Online {
			continue
		}
		for _, lk := range p.Links {
			if lk.Target != r.selfKey && !peerOnline[lk.Target] {
				continue
			}
			if p.NodeKey == lk.Target || p.NodeKey.IsZero() || lk.Target.IsZero() {
				continue
			}
			cost := lk.EffectiveCostMs()
			if cost <= 0 {
				cost = DefaultLinkRTT
			}
			dir := linkDirection{from: p.NodeKey, to: lk.Target}
			if prev, ok := reported[dir]; !ok || cost < prev {
				reported[dir] = cost
			}
			if lk.Proto.Valid() {
				protocols[dir] = lk.Proto
			}
		}
	}

	// 1. Add Self's live verified direct links, weighted by max(Self, Peer->Self) so asymmetric loss is never masked.
	for _, lk := range selfDirect {
		if peerOnline[lk.Target] {
			cost := lk.EffectiveCostMs()
			if revCost, ok := reported[linkDirection{from: lk.Target, to: r.selfKey}]; ok && revCost > cost {
				cost = revCost
			}
			addDirectedEdge(r.selfKey, lk.Target, cost)
		}
	}

	// 2. Add peer-to-peer links from online peers.
	// When both endpoints report a link, use max(costUV, costVU) so congestion or packet loss in either
	// direction penalizes the hop instead of being hidden by an idle/uncalibrated reverse report.
	// When only one endpoint has flushed its heartbeat so far, treat the verified tunnel symmetrically.
	for dir, costUV := range reported {
		if dir.from == r.selfKey || dir.to == r.selfKey {
			continue
		}
		pairCost := costUV
		if costVU, ok := reported[linkDirection{from: dir.to, to: dir.from}]; ok && costVU > pairCost {
			pairCost = costVU
		}
		addDirectedEdge(dir.from, dir.to, pairCost)
		addDirectedEdge(dir.to, dir.from, pairCost)
	}

	// Sort adjacency lists deterministically so Go map iteration order never alters route selection.
	for u := range adj {
		slices.SortFunc(adj[u], func(a, b edge) int {
			return bytes.Compare(a.to[:], b.to[:])
		})
	}

	rawRoutes, rawRelay := shortestRoutes(r.selfKey, dijkstraItem{node: r.selfKey}, adj, canTransit)
	computed := stabilizeRoutes(r.selfKey, now, 1, rawRoutes, r.incumbents, adj, canTransit)
	computedRelay := stabilizeRoutes(r.selfKey, now, 2, rawRelay, r.relayIncumbents, adj, canTransit)

	pinned := make(map[types.PublicKey]Route, len(pins))
	activePins := make(map[linkDirection]bool, len(pins))
	byRelay := make(map[types.PublicKey]map[types.PublicKey]Route)
	for destination, relay := range pins {
		if !canTransit[relay] || destination == relay {
			continue
		}
		routes, found := byRelay[relay]
		if !found {
			if hopCost, ok := lookupEdgeCost(adj[r.selfKey], relay); ok {
				_, routes = shortestRoutes(r.selfKey, dijkstraItem{
					node: relay, cost: hopCost, path: []types.PublicKey{relay},
				}, adj, canTransit)
			}
			byRelay[relay] = routes
		}
		if cand, ok := routes[destination]; ok {
			pinKey := linkDirection{from: destination, to: relay}
			activePins[pinKey] = true
			inc := r.pinnedIncumbents[pinKey]
			chosen, nextInc := stabilizeSingleRoute(r.selfKey, now, 2, cand, inc, adj, canTransit)
			r.pinnedIncumbents[pinKey] = nextInc
			pinned[destination] = chosen
		}
	}
	for pinKey := range r.pinnedIncumbents {
		if !activePins[pinKey] {
			delete(r.pinnedIncumbents, pinKey)
		}
	}

	r.current.Store(&routeSnapshot{
		routes: computed, relayRoutes: computedRelay, names: names,
		pinned: pinned, protocols: protocols,
	})
}

func stabilizeRoutes(
	self types.PublicKey,
	now time.Time,
	minHops int,
	candidates map[types.PublicKey]Route,
	stateMap map[types.PublicKey]*incumbentRouteState,
	adj map[types.PublicKey][]edge,
	canTransit map[types.PublicKey]bool,
) map[types.PublicKey]Route {
	for dst := range stateMap {
		if _, ok := candidates[dst]; !ok {
			delete(stateMap, dst)
		}
	}
	out := make(map[types.PublicKey]Route, len(candidates))
	for dst, cand := range candidates {
		chosen, nextState := stabilizeSingleRoute(self, now, minHops, cand, stateMap[dst], adj, canTransit)
		stateMap[dst] = nextState
		out[dst] = chosen
	}
	return out
}

func stabilizeSingleRoute(
	self types.PublicKey,
	now time.Time,
	minHops int,
	cand Route,
	inc *incumbentRouteState,
	adj map[types.PublicKey][]edge,
	canTransit map[types.PublicKey]bool,
) (Route, *incumbentRouteState) {
	adopt := func() (Route, *incumbentRouteState) {
		return cand, &incumbentRouteState{
			hops:       slices.Clone(cand.Hops),
			switchedAt: now,
		}
	}
	if inc == nil || len(inc.hops) == 0 {
		return adopt()
	}
	if slices.Equal(inc.hops, cand.Hops) {
		inc.challengerHops = nil
		inc.challengerWins = 0
		inc.lastChallengerT = time.Time{}
		return cand, inc
	}

	// If the incumbent path lost any hop or CanRelay transit permission, fail over immediately (0ms delay).
	incCost, valid := evaluatePathCost(self, inc.hops, minHops, adj, canTransit)
	if !valid {
		return adopt()
	}

	keepIncumbent := func() (Route, *incumbentRouteState) {
		hops := slices.Clone(inc.hops)
		return Route{
			Destination:   cand.Destination,
			NextHop:       hops[0],
			Hops:          hops,
			TotalCostMs:   incCost,
			IsPeerRelayed: len(hops) > 1,
		}, inc
	}

	improvement := incCost - cand.TotalCostMs
	margin := max(routeSwitchMinMarginMs, incCost*routeSwitchRelMargin)
	if improvement <= margin {
		inc.challengerHops = nil
		inc.challengerWins = 0
		inc.lastChallengerT = time.Time{}
		return keepIncumbent()
	}

	// Fast-bypass hold-down when the incumbent suffers severe degradation (e.g. packet loss / blackhole)
	// or a newly calibrated shortcut is dramatically faster.
	if isSevereRouteGap(incCost, cand.TotalCostMs) {
		return adopt()
	}

	if !slices.Equal(inc.challengerHops, cand.Hops) {
		inc.challengerHops = slices.Clone(cand.Hops)
		inc.challengerWins = 1
		inc.lastChallengerT = now
		return keepIncumbent()
	}
	if now.Sub(inc.lastChallengerT) >= routeChallengerMinGap {
		inc.challengerWins++
		inc.lastChallengerT = now
	}
	if inc.challengerWins >= routeChallengerWins && now.Sub(inc.switchedAt) >= routeHoldDownDuration {
		return adopt()
	}
	return keepIncumbent()
}

func isSevereRouteGap(incCost, candCost float64) bool {
	diff := incCost - candCost
	if candCost <= 0 {
		return diff >= routeDramaticShortcutMs
	}
	return (diff >= routeSevereGapAbsMs && incCost >= candCost*routeSevereGapRatio) ||
		(diff >= routeDramaticShortcutMs && incCost >= candCost*routeDramaticShortcutMul)
}

func evaluatePathCost(
	self types.PublicKey,
	hops []types.PublicKey,
	minHops int,
	adj map[types.PublicKey][]edge,
	canTransit map[types.PublicKey]bool,
) (float64, bool) {
	if len(hops) < minHops || len(hops) == 0 || len(hops) > MaxMeshHops {
		return 0, false
	}
	prev := self
	total := 0.0
	for i, hop := range hops {
		if hop == self || containsKey(hops[:i], hop) {
			return 0, false
		}
		if i < len(hops)-1 && !canTransit[hop] {
			return 0, false
		}
		edgeCost, ok := lookupEdgeCost(adj[prev], hop)
		if !ok {
			return 0, false
		}
		total += edgeCost
		if i > 0 {
			total += HopPenaltyMs
		}
		prev = hop
	}
	return math.Round(total*100) / 100, true
}

func lookupEdgeCost(edges []edge, to types.PublicKey) (float64, bool) {
	for _, e := range edges {
		if e.to == to {
			return e.costMs, true
		}
	}
	return 0, false
}

func shortestRoutes(self types.PublicKey, start dijkstraItem, adj map[types.PublicKey][]edge, canTransit map[types.PublicKey]bool) (map[types.PublicKey]Route, map[types.PublicKey]Route) {
	type stateKey struct {
		node types.PublicKey
		hops int
	}
	type visitedState struct {
		cost float64
		path []types.PublicKey
	}
	bestDist := make(map[types.PublicKey]float64, len(adj))
	bestPath := make(map[types.PublicKey][]types.PublicKey, len(adj))
	bestRelayDist := make(map[types.PublicKey]float64, len(adj))
	bestRelayPath := make(map[types.PublicKey][]types.PublicKey, len(adj))
	bestDist[start.node] = start.cost

	pq := &dijkstraHeap{start}
	heap.Init(pq)

	visitedAtHop := make(map[stateKey]visitedState)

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

			newPath := make([]types.PublicKey, nextHops)
			copy(newPath, cur.path)
			newPath[nextHops-1] = e.to

			sk := stateKey{node: e.to, hops: nextHops}
			if prev, seen := visitedAtHop[sk]; seen && compareCandidatePaths(prev.cost, prev.path, newCost, newPath) <= 0 {
				continue
			}
			visitedAtHop[sk] = visitedState{cost: newCost, path: newPath}

			if prevBest, ok := bestDist[e.to]; !ok || compareCandidatePaths(newCost, newPath, prevBest, bestPath[e.to]) < 0 {
				bestDist[e.to] = newCost
				bestPath[e.to] = newPath
			}
			if nextHops >= 2 {
				if prevRelayBest, ok := bestRelayDist[e.to]; !ok || compareCandidatePaths(newCost, newPath, prevRelayBest, bestRelayPath[e.to]) < 0 {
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

func compareCandidatePaths(costA float64, pathA []types.PublicKey, costB float64, pathB []types.PublicKey) int {
	if costA+costTieEpsilon < costB {
		return -1
	}
	if costB+costTieEpsilon < costA {
		return 1
	}
	if c := cmp.Compare(len(pathA), len(pathB)); c != 0 {
		return c
	}
	for i := range pathA {
		if c := bytes.Compare(pathA[i][:], pathB[i][:]); c != 0 {
			return c
		}
	}
	return 0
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

// AllRoutes returns a deterministic snapshot of all computed mesh routes and node display names.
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
	slices.SortFunc(out, func(a, b Route) int {
		return bytes.Compare(a.Destination[:], b.Destination[:])
	})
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

func (h dijkstraHeap) Len() int { return len(h) }
func (h dijkstraHeap) Less(i, j int) bool {
	return compareCandidatePaths(h[i].cost, h[i].path, h[j].cost, h[j].path) < 0
}
func (h dijkstraHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *dijkstraHeap) Push(x any)   { *h = append(*h, x.(dijkstraItem)) }
func (h *dijkstraHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
}
