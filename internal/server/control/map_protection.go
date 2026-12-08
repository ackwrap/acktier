package control

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

const (
	defaultMapStreamRateBurst  = 3.0
	defaultMapStreamRateRefill = 30 * time.Second
	defaultNodeFlapWindow      = 60 * time.Second
	defaultNodeFlapThreshold   = 3
	rateTokenEpsilon           = 1e-9
)

type mapStreamRateState struct {
	tokens              float64
	lastRefill          time.Time
	withdrawalSignature string
	withdrawalInFlight  bool
}

// reserveWithdrawalLocked allows one priority response per signed publication.
// Ordinary tokens still permit retransmission if the client lost the response.
func (rt *tenantRuntime) reserveWithdrawalLocked(id types.NodeID, env *types.OwnerAuthorization, allowed bool) bool {
	if st := rt.mapStreamRates[id]; st != nil {
		signature := string(env.Signature)
		if st.withdrawalSignature == signature && (!allowed || st.withdrawalInFlight) {
			return false
		}
		st.withdrawalSignature = signature
		st.withdrawalInFlight = true
	}
	return true
}

func (rt *tenantRuntime) writeWithdrawal(w *countingResponseWriter, rc *http.ResponseController, id types.NodeID, key types.PublicKey, bearer, networkID string, env *types.OwnerAuthorization) {
	delivered := false
	defer func() {
		rt.subMu.Lock()
		rt.releaseMapStreamLocked(id)
		if st := rt.mapStreamRates[id]; st != nil && st.withdrawalSignature == string(env.Signature) {
			st.withdrawalInFlight = false
			if !delivered {
				st.withdrawalSignature = ""
			}
		}
		rt.subMu.Unlock()
	}()
	if !rt.authenticateNodeToken(key, bearer) {
		writeError(w, http.StatusUnauthorized, "unauthorized node")
		return
	}
	now := time.Now().UTC()
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	_ = rc.SetWriteDeadline(now.Add(10 * time.Second))
	var frameBuf bytes.Buffer
	err := json.NewEncoder(&frameBuf).Encode(types.MapStreamEvent{
		Type: "netmap", SentAt: now.UnixMilli(),
		NetMap: &types.NetMap{
			OwnerNetworkID: networkID, OwnerAuthorization: env, Revision: rt.revision.Load(),
			Self: types.PeerNode{ID: id, NodeKey: key}, UpdatedAt: now,
		},
	})
	if err == nil && writeCountedStreamPayload(w, rc, frameBuf.Bytes(), &rt.mapStats.initMapBytes, &rt.mapStats.initMapsSent) {
		delivered = true
	}
}

// writeCountedStreamPayload records wire bytes and message delivery before
// writing and flushing to the underlying HTTP stream, rolling back on write or
// flush failure so a peer reading the trailing newline always observes updated
// counters immediately without racing the server goroutine.
func writeCountedStreamPayload(w io.Writer, rc *http.ResponseController, payload []byte, bytesCounter, sentCounter *atomic.Uint64) bool {
	wireLen := uint64(len(payload))
	if bytesCounter != nil && wireLen > 0 {
		bytesCounter.Add(wireLen)
	}
	if sentCounter != nil {
		sentCounter.Add(1)
	}
	n, err := w.Write(payload)
	if err == nil {
		err = rc.Flush()
	}
	if err != nil {
		if sentCounter != nil {
			sentCounter.Add(^uint64(0))
		}
		if bytesCounter != nil {
			accepted := uint64(max(n, 0))
			if wireLen > accepted {
				rejected := wireLen - accepted
				bytesCounter.Add(-rejected)
			}
		}
		return false
	}
	return true
}

// NodeBroadcastCounts tracks per-node connectivity and metric broadcast triggers.
type NodeBroadcastCounts struct {
	Fast     uint64             `json:"fast"`
	Dampened uint64             `json:"dampened"`
	Metric   uint64             `json:"metric"`
	Reasons  NodeTriggerReasons `json:"reasons"`
}

// Fields co-occurring in one heartbeat are counted independently, even if
// their eventual deliveries share a single coalesced wave.
type NodeTriggerReasons struct {
	Online          uint64 `json:"online,omitempty"`
	Endpoints       uint64 `json:"endpoints,omitempty"`
	RelayCapability uint64 `json:"relayCapability,omitempty"`
	MeshSourceRoute uint64 `json:"meshSourceRoute,omitempty"`
	LegacyHints     uint64 `json:"legacyHints,omitempty"`
	LinkStructure   uint64 `json:"linkStructure,omitempty"`
	LinkMetrics     uint64 `json:"linkMetrics,omitempty"`
	Routes          uint64 `json:"routes,omitempty"`
	Registration    uint64 `json:"registration,omitempty"`
	StreamPresence  uint64 `json:"streamPresence,omitempty"`
}

// MapTrafficStats is a point-in-time snapshot of map stream egress, rate-limiting,
// and broadcast trigger counters for a tenant runtime.
type MapTrafficStats struct {
	InitMapsSent         uint64                                  `json:"initMapsSent"`
	InitMapBytes         uint64                                  `json:"initMapBytes"`
	BroadcastMapsSent    uint64                                  `json:"broadcastMapsSent"`
	BroadcastMapBytes    uint64                                  `json:"broadcastMapBytes"`
	RateLimited          uint64                                  `json:"rateLimited"`
	PolicyBroadcasts     uint64                                  `json:"policyBroadcasts"`
	StructuralBroadcasts uint64                                  `json:"structuralBroadcasts"`
	MetricBroadcasts     uint64                                  `json:"metricBroadcasts"`
	DampenedBroadcasts   uint64                                  `json:"dampenedBroadcasts"`
	PerNodeTriggers      map[types.PublicKey]NodeBroadcastCounts `json:"-"`
}

type mapTrafficCounters struct {
	initMapsSent         atomic.Uint64
	initMapBytes         atomic.Uint64
	broadcastMapsSent    atomic.Uint64
	broadcastMapBytes    atomic.Uint64
	rateLimited          atomic.Uint64
	policyBroadcasts     atomic.Uint64
	structuralBroadcasts atomic.Uint64
	metricBroadcasts     atomic.Uint64
	dampenedBroadcasts   atomic.Uint64

	perNodeMu sync.Mutex
	perNode   map[types.PublicKey]NodeBroadcastCounts
}

// countingResponseWriter wraps an http.ResponseWriter to count actual wire bytes
// written (post-gzip when gzip is enabled) while preserving http.Flusher and
// http.ResponseController unwrapping.
type countingResponseWriter struct {
	http.ResponseWriter
	written atomic.Int64
}

func (cw *countingResponseWriter) Write(p []byte) (int, error) {
	n, err := cw.ResponseWriter.Write(p)
	if n > 0 {
		cw.written.Add(int64(n))
	}
	return n, err
}

func (cw *countingResponseWriter) Flush() {
	if f, ok := cw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (cw *countingResponseWriter) FlushError() error {
	return http.NewResponseController(cw.ResponseWriter).Flush()
}

func (cw *countingResponseWriter) Unwrap() http.ResponseWriter {
	return cw.ResponseWriter
}

// SetMapStreamRateLimit overrides the per-node /api/v1/node/map/stream connect
// token bucket parameters. Setting refill <= 0 disables connect rate limiting.
func (s *Server) SetMapStreamRateLimit(burst float64, refill time.Duration) {
	s.mapStreamRateBurst = burst
	s.mapStreamRateRefill = refill
}

// SetNodeFlapLimit overrides the per-node connectivity flap dampening window
// and trigger threshold. Setting window <= 0 or threshold <= 0 disables dampening.
func (s *Server) SetNodeFlapLimit(window time.Duration, threshold int) {
	s.nodeFlapWindow = window
	s.nodeFlapThreshold = threshold
}

// MapTrafficStats returns a snapshot of the tenant runtime's map egress and
// broadcast reason counters.
func (rt *tenantRuntime) MapTrafficStats() MapTrafficStats {
	rt.mapStats.perNodeMu.Lock()
	perNode := make(map[types.PublicKey]NodeBroadcastCounts, len(rt.mapStats.perNode))
	for k, v := range rt.mapStats.perNode {
		perNode[k] = v
	}
	rt.mapStats.perNodeMu.Unlock()

	return MapTrafficStats{
		InitMapsSent:         rt.mapStats.initMapsSent.Load(),
		InitMapBytes:         rt.mapStats.initMapBytes.Load(),
		BroadcastMapsSent:    rt.mapStats.broadcastMapsSent.Load(),
		BroadcastMapBytes:    rt.mapStats.broadcastMapBytes.Load(),
		RateLimited:          rt.mapStats.rateLimited.Load(),
		PolicyBroadcasts:     rt.mapStats.policyBroadcasts.Load(),
		StructuralBroadcasts: rt.mapStats.structuralBroadcasts.Load(),
		MetricBroadcasts:     rt.mapStats.metricBroadcasts.Load(),
		DampenedBroadcasts:   rt.mapStats.dampenedBroadcasts.Load(),
		PerNodeTriggers:      perNode,
	}
}

func (rt *tenantRuntime) recordPerNodeTrigger(nodeKey types.PublicKey, update func(*NodeBroadcastCounts)) {
	if nodeKey.IsZero() {
		return
	}
	rt.mapStats.perNodeMu.Lock()
	if rt.mapStats.perNode == nil {
		rt.mapStats.perNode = make(map[types.PublicKey]NodeBroadcastCounts)
	}
	counts := rt.mapStats.perNode[nodeKey]
	update(&counts)
	rt.mapStats.perNode[nodeKey] = counts
	rt.mapStats.perNodeMu.Unlock()
}

// mapStreamRetryDelayLocked refills the bucket without spending a token.
// Admission holds subMu through the capacity checks and the final charge.
func (rt *tenantRuntime) mapStreamRetryDelayLocked(nodeID types.NodeID, now time.Time) time.Duration {
	refill := rt.server.mapStreamRateRefill
	if refill <= 0 {
		return 0
	}
	burst := rt.server.mapStreamRateBurst
	if burst <= 0 {
		burst = defaultMapStreamRateBurst
	}
	if rt.mapStreamRates == nil {
		rt.mapStreamRates = make(map[types.NodeID]*mapStreamRateState)
	}
	st := rt.mapStreamRates[nodeID]
	if st == nil {
		st = &mapStreamRateState{tokens: burst, lastRefill: now}
		rt.mapStreamRates[nodeID] = st
	}
	if elapsed := now.Sub(st.lastRefill); elapsed > 0 {
		st.tokens += float64(elapsed) / float64(refill)
		if st.tokens > burst {
			st.tokens = burst
		}
		st.lastRefill = now
	}
	if st.tokens+rateTokenEpsilon >= 1.0 {
		return 0
	}
	needed := 1.0 - st.tokens
	retryAfter := time.Duration(math.Ceil(needed * float64(refill)))
	if retryAfter < time.Nanosecond {
		retryAfter = time.Nanosecond
	}
	return retryAfter
}

func (rt *tenantRuntime) spendMapStreamTokenLocked(id types.NodeID) {
	if st := rt.mapStreamRates[id]; st != nil && rt.server.mapStreamRateRefill > 0 {
		st.tokens = max(0, st.tokens-1)
	}
}

func retryAfterSeconds(d time.Duration) int {
	if d <= 0 {
		return 1
	}
	secs := int((d + time.Second - 1) / time.Second)
	if secs < 1 {
		return 1
	}
	return secs
}

// extendOfflineTimerForRateLimitLocked reschedules an already-pending offline
// grace timer so an authenticated node obeying our Retry-After header does not
// artificially flap offline and back online across the fleet. Caller must hold
// rt.subMu.Lock().
func (rt *tenantRuntime) extendOfflineTimerForRateLimitLocked(id types.NodeID, nodeKey types.PublicKey, retryAfter time.Duration) {
	grace := rt.server.offlineGracePeriod
	if grace <= 0 || rt.offlineTimers[id] == nil {
		return
	}
	extra := grace / 2
	if extra < time.Second {
		extra = time.Second
	}
	delay := retryAfter + extra
	if delay < grace {
		delay = grace
	}
	rt.scheduleNodeOfflineAfterLocked(id, nodeKey, delay)
}

func (rt *tenantRuntime) hasPendingFastBroadcast() bool {
	rt.broadcastSchedMu.Lock()
	pending := rt.broadcastTimer != nil
	rt.broadcastSchedMu.Unlock()
	return pending
}

// recordConnectivityFlap records a structural connectivity trigger for nodeKey
// in its sliding window and reports whether the node has exceeded nodeFlapThreshold
// triggers within nodeFlapWindow. Multiple triggers from the same node that
// coalesce into an already-pending fast broadcast wave count as one trigger.
func (rt *tenantRuntime) recordConnectivityFlap(nodeKey types.PublicKey, now time.Time) (dampened bool, coalesced bool) {
	window := rt.server.nodeFlapWindow
	threshold := rt.server.nodeFlapThreshold
	if window <= 0 || threshold <= 0 || nodeKey.IsZero() {
		return false, false
	}
	rev := rt.revision.Load()
	pendingFast := rt.hasPendingFastBroadcast()
	cutoff := now.Add(-window)
	rt.flapMu.Lock()
	defer rt.flapMu.Unlock()
	if rt.nodeFlapTimes == nil {
		rt.nodeFlapTimes = make(map[types.PublicKey][]time.Time)
	}
	if rt.nodeFlapLastRev == nil {
		rt.nodeFlapLastRev = make(map[types.PublicKey]uint64)
	}
	ts := rt.nodeFlapTimes[nodeKey]
	keep := ts[:0]
	for _, t := range ts {
		if t.After(cutoff) {
			keep = append(keep, t)
		}
	}
	if len(keep) > 0 && len(keep) < threshold && pendingFast && rt.nodeFlapLastRev[nodeKey] == rev {
		rt.nodeFlapTimes[nodeKey] = keep
		return false, true
	}
	keep = append(keep, now)
	if limit := threshold + 1; len(keep) > limit {
		keep = append(keep[:0], keep[len(keep)-limit:]...)
	}
	rt.nodeFlapTimes[nodeKey] = keep
	rt.nodeFlapLastRev[nodeKey] = rev
	return len(keep) > threshold, false
}

// triggerConnectivityBroadcast applies per-node flap dampening to connectivity
// changes (heartbeat structural changes and online/offline transitions).
// Unthrottled triggers use the fast path (immediate emit or 50ms coalesce);
// dampened triggers coalesce into the slow metric broadcast window.
func (rt *tenantRuntime) triggerConnectivityBroadcast(nodeKey types.PublicKey, now time.Time, immediate bool) {
	dampened, coalesced := rt.recordConnectivityFlap(nodeKey, now)
	if coalesced {
		// Presence was updated before we observed the pending wave. Even if
		// the timer just fired, it already covers that update.
		return
	}
	if dampened {
		rt.mapStats.dampenedBroadcasts.Add(1)
		rt.recordPerNodeTrigger(nodeKey, func(c *NodeBroadcastCounts) { c.Dampened++ })
		rt.scheduleMetricBroadcast()
		return
	}
	rt.mapStats.structuralBroadcasts.Add(1)
	rt.recordPerNodeTrigger(nodeKey, func(c *NodeBroadcastCounts) { c.Fast++ })
	if immediate {
		rt.emitTopologyBroadcast()
		return
	}
	rt.scheduleTopologyBroadcast()
}

// triggerUnthrottledStructuralBroadcast schedules a fast broadcast that bypasses
// per-node flap dampening (e.g. advertised route changes on heartbeat).
func (rt *tenantRuntime) triggerUnthrottledStructuralBroadcast(nodeKey types.PublicKey) {
	rt.mapStats.structuralBroadcasts.Add(1)
	rt.recordPerNodeTrigger(nodeKey, func(c *NodeBroadcastCounts) { c.Fast++ })
	rt.scheduleTopologyBroadcast()
}

// triggerMetricBroadcast records a metric-only link change and schedules it in
// the slow metric broadcast window.
func (rt *tenantRuntime) triggerMetricBroadcast(nodeKey types.PublicKey) {
	rt.mapStats.metricBroadcasts.Add(1)
	rt.recordPerNodeTrigger(nodeKey, func(c *NodeBroadcastCounts) { c.Metric++ })
	rt.scheduleMetricBroadcast()
}
