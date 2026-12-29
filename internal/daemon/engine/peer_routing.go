package engine

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/mesh"
	"github.com/ackwrap/acktier/internal/daemon/nat"
	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	centerRelayPenaltyMs      = 6.0
	outboundPeerWriteTimeout  = 5 * time.Second
	unmeasuredDirectLinkRTTMs = 65.0

	pathModeHoldDown          = 8 * time.Second
	directRecoverHoldDown     = 10 * time.Second
	directToRelayMinMarginMs  = 15.0
	directToRelayRelMargin    = 0.20
	relayToDirectExitMarginMs = 5.0
	relayToRelayMinMarginMs   = 8.0
	relayToRelayRelMargin     = 0.15
)

type peerRuntime struct {
	firstTransport       atomic.Pointer[types.TransportProto]
	lastLoadTraffic      uint64          // Owned by maintenanceLoop.
	lastLoadProbe        time.Time       // Owned by maintenanceLoop.
	nodeKey              types.PublicKey // Immutable; a new key gets a new peerRuntime.
	mu                   sync.RWMutex
	meta                 types.PeerNode
	lastHandshake        time.Time
	lastPunch            time.Time
	udpPunch             *udpPunchAttempt
	lastDirectChallenge  time.Time
	lastInboundPingWin   time.Time
	inboundPingCount     int
	outboundProbeWindow  peerProbeWindow
	echoHealth           peerEchoHealth // protected by mu
	lastRTTMicros        int64
	autoPath             atomic.Pointer[autoPathState]
	lastProtoProbeNano   atomic.Int64
	meshSchedule         meshProbeSchedule
	probeTrafficBytes    uint64 // protected by mu; excludes control packets
	lastTrafficAt        time.Time
	idleSince            time.Time
	sleeping             atomic.Bool
	wakePath             atomic.Pointer[idleWakePath]
	lastTransitNano      atomic.Int64
	reportedPrimary      transport.PathQuality
	lastIdleDirectProbe  time.Time
	lastCandidateScan    time.Time
	lastMaintenancePath  types.Endpoint
	pendingMeshProbe     meshRTTProbe
	lastMeshRTT          meshRTTSample
	lastExitProbe        time.Time
	exitProbeMisses      int
	hasExitV4            bool
	hasExitV6            bool
	nonDefaultSubnets    []netip.Prefix
	rxBytes              atomic.Uint64
	txBytes              atomic.Uint64
	lastCenterRelayRTTUs atomic.Int64
	meshFastTxReady      atomic.Bool
	lastMeshBindNano     atomic.Int64
	tcpFlows             tcpFlowTable // Legacy two-candidate TCP affinity.
	pathMTU              atomic.Pointer[probedPathMTU]
	lastMTUProbeNano     atomic.Int64
	mtuProbeMu           sync.Mutex
	pendingMTUProbes     map[uint64]pendingMTUProbe
}

type routeEntry struct {
	prefix netip.Prefix
	peer   *peerRuntime
}

func (e *Engine) getPeerRuntime(key types.PublicKey) *peerRuntime {
	e.mu.RLock()
	pr := e.peersByKey[key]
	e.mu.RUnlock()
	return pr
}

// lookupPeerByDstIP resolves the target peer for outbound packet dst and reports whether it matched via Exit Node.
func (e *Engine) lookupPeerByDstIP(dst netip.Addr) (target *peerRuntime, viaExit bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.lookupPeerByDstIPLocked(dst)
}

// Caller must hold e.mu for reading or writing.
func (e *Engine) lookupPeerByDstIPLocked(dst netip.Addr) (*peerRuntime, bool) {
	if dst == e.netMap.Self.IPv4 || dst == e.netMap.Self.IPv6 {
		return nil, false
	}
	if pr, ok := e.peersByIP[dst]; ok {
		return pr, false
	}
	if e.isOverlayAddr(dst) || types.IsSpecialNonRoutableAddr(dst) {
		// Unknown overlay IPs and loopback/link-local/multicast NEVER fall through to Subnet or Exit routes!
		return nil, false
	}
	var best *peerRuntime
	bestBits := -1
	for _, re := range e.routeTable {
		if re.prefix.Contains(dst) && re.prefix.Bits() > bestBits {
			best = re.peer
			bestBits = re.prefix.Bits()
		}
	}
	if best != nil {
		return best, false
	}
	if e.exitNodePeer != nil {
		e.exitNodePeer.mu.RLock()
		okFamily := (dst.Is4() && e.exitNodePeer.hasExitV4) || (dst.Is6() && e.exitNodePeer.hasExitV6)
		e.exitNodePeer.mu.RUnlock()
		if okFamily {
			return e.exitNodePeer, true
		}
	}
	return nil, false
}

func (e *Engine) recomputeMeshRoutes() []types.PeerLink {
	e.meshRouteMu.Lock()
	defer e.meshRouteMu.Unlock()
	return e.recomputeMeshRoutesLocked()
}

func (e *Engine) recomputeMeshRoutesLocked() []types.PeerLink {
	links, sleeping := e.collectPeerLinks(false)
	e.mu.RLock()
	peers := make([]types.PeerNode, len(e.netMap.Peers))
	copy(peers, e.netMap.Peers)
	e.mu.RUnlock()
	var configured map[types.PublicKey][]types.PeerRouteHop
	if routes := e.peerRoutes.Load(); routes != nil {
		configured = *routes
	}
	e.meshRouter.RecomputeWithSleepingRelays(links, sleeping, peers, configured)
	return links
}

func (e *Engine) collectDirectLinks() []types.PeerLink {
	return e.collectLinks(false)
}

func (e *Engine) collectLinks(report bool) []types.PeerLink {
	links, _ := e.collectPeerLinks(report)
	return links
}

func (e *Engine) collectPeerLinks(report bool) (links, sleeping []types.PeerLink) {
	e.mu.RLock()
	peers := make([]*peerRuntime, 0, len(e.peersByKey))
	for _, peer := range e.peersByKey {
		peers = append(peers, peer)
	}
	e.mu.RUnlock()

	for _, peer := range peers {
		k := peer.nodeKey
		if !e.pinnedPeerRelay(k).IsZero() {
			continue
		}
		q, ok := e.meshHopQuality(k)
		var idle bool
		var wakeOnly bool
		if report {
			peer.mu.Lock()
			idle = peer.sleeping.Load() || peer.idleForProbesLocked(time.Now())
			if !idle && !ok {
				_, idle = e.pendingWakeEndpoint(peer, "")
			}
			if ok {
				peer.reportedPrimary = q
			} else if idle && peer.meta.Online {
				q = peer.reportedPrimary
				ok = q.Endpoint.Addr != "" && e.selector.HasIdleProof(k, q.Endpoint)
			}
			if !ok {
				peer.reportedPrimary = transport.PathQuality{}
			}
			peer.mu.Unlock()
		} else if !ok {
			peer.mu.RLock()
			q = peer.reportedPrimary
			wakeOnly = peer.meta.CanRelay && peer.sleeping.Load()
			ep, pending := e.pendingWakeEndpoint(peer, "")
			ok = peer.meta.Online && q.Endpoint.Addr != "" && ((pending && ep == q.Endpoint) ||
				(wakeOnly && e.selector.HasIdleProof(k, q.Endpoint)))
			peer.mu.RUnlock()
			idle = ok
		}
		if ok {
			rttMs := q.RTTMillis
			if q.ObservedRTTMillis <= 0 {
				if q.Endpoint.IsLAN {
					rttMs = 5.0
				} else {
					// Avoid advertising an uncalibrated WAN handshake link as a 15ms shortcut
					// before the calibration burst measures true round-trip latency.
					rttMs = unmeasuredDirectLinkRTTMs
				}
			} else if rttMs <= 0 {
				rttMs = 5.0
			}
			manual := e.manualPeerTransport(k)
			var protos []types.TransportProto
			if idle && !report {
				// Only the specific primary is eligible for a bounded wake.
				protos = []types.TransportProto{q.Endpoint.Proto}
			} else if idle {
				protos = e.selector.ReportedProtos(k, q.Endpoint)
			} else {
				protos = e.selector.VerifiedProtos(k)
			}
			protos = slices.DeleteFunc(protos, func(proto types.TransportProto) bool {
				return !e.hub.HasProto(proto) || (e.disableUDP && proto.UsesUDP()) || (manual != "" && manual != proto)
			})
			if !slices.Contains(protos, q.Endpoint.Proto) {
				continue
			}
			link := types.PeerLink{
				Target:          k,
				RTTMillis:       rttMs,
				JitterMillis:    q.JitterMillis,
				LossRate:        q.LossRate,
				Proto:           q.Endpoint.Proto,
				Protos:          protos,
				Delivery:        q.Delivery,
				ReverseDelivery: q.ReverseDelivery,
				Load:            q.Load,
				ReverseLoad:     q.ReverseLoad,
			}
			if report && !idle {
				link.DatagramBudget = e.reportDatagramBudget(peer, protos)
			}
			if wakeOnly {
				sleeping = append(sleeping, link)
			} else {
				links = append(links, link)
			}
		}
	}
	order := func(a, b types.PeerLink) int {
		return bytes.Compare(a.Target[:], b.Target[:])
	}
	slices.SortFunc(links, order)
	slices.SortFunc(sleeping, order)
	return links, sleeping
}

type pathDecisionKind uint8

const (
	pathDecisionNone pathDecisionKind = iota
	pathDecisionDirect
	pathDecisionPeerMesh
	pathDecisionCenterRelay
)

func (e *Engine) estimateCenterRelayCostMs(pr *peerRuntime) (rttMs float64, costMs float64, ok bool) {
	if !e.relayCli.canRelayData() {
		return 0, 0, false
	}
	if pr != nil {
		peerRelayUs := pr.lastCenterRelayRTTUs.Load()
		if peerRelayUs > 0 {
			rttMs = float64(peerRelayUs) / 1000.0
			return rttMs, rttMs + centerRelayPenaltyMs, true
		}
	}
	srvRTT := e.relayCli.RTTMillis()
	if srvRTT > 0 {
		rttMs = srvRTT * 2.0
	} else {
		rttMs = 15.0
	}
	return rttMs, rttMs + centerRelayPenaltyMs, true
}

type autoPathState struct {
	mode                  pathDecisionKind
	changedAtNano         int64
	demotedFromDirectNano int64
}

func (pr *peerRuntime) resetAutoPathState() {
	if pr == nil {
		return
	}
	pr.autoPath.Store(nil)
}

func nextAutoPathState(cur autoPathState, next pathDecisionKind, nowNano int64, stampHoldDown bool, setDemoted bool, clearDemoted bool) autoPathState {
	out := cur
	if cur.mode != next {
		out.mode = next
		if stampHoldDown {
			out.changedAtNano = nowNano
		} else {
			out.changedAtNano = 0
		}
	} else if stampHoldDown && out.changedAtNano == 0 {
		out.changedAtNano = nowNano
	}
	if setDemoted {
		out.demotedFromDirectNano = nowNano
	} else if clearDemoted {
		out.demotedFromDirectNano = 0
	}
	return out
}

func isSevereRelaySwitchGap(incCost, candCost float64) bool {
	diff := incCost - candCost
	if candCost <= 0 {
		return diff >= 25.0
	}
	return (diff >= 50.0 && incCost >= candCost*1.8) || (diff >= 25.0 && incCost >= candCost*2.5)
}

// peekPathDecision evaluates the current path for read-only callers (Status, PMTUD, DNS)
// without mutating hysteresis or hold-down state.
func (e *Engine) peekPathDecision(pr *peerRuntime, peerKey types.PublicKey) (pathDecisionKind, types.Endpoint, mesh.Route, float64) {
	var cur autoPathState
	if pr != nil {
		if p := pr.autoPath.Load(); p != nil {
			cur = *p
		}
	}
	mode, ep, rt, cost, _, _ := e.computePathDecision(pr, peerKey, e.now().UnixNano(), cur)
	return mode, ep, rt, cost
}

func (e *Engine) selectPathDecision(pr *peerRuntime, peerKey types.PublicKey) (pathDecisionKind, types.Endpoint, mesh.Route, float64) {
	for {
		var oldPtr *autoPathState
		var cur autoPathState
		if pr != nil {
			oldPtr = pr.autoPath.Load()
			if oldPtr != nil {
				cur = *oldPtr
			}
		}
		mode, ep, rt, cost, next, stateful := e.computePathDecision(pr, peerKey, e.now().UnixNano(), cur)
		if pr == nil || !stateful {
			return mode, ep, rt, cost
		}
		if oldPtr != nil && *oldPtr == next {
			return mode, ep, rt, cost
		}
		if oldPtr == nil && next == (autoPathState{}) {
			return mode, ep, rt, cost
		}
		committed := next
		if pr.autoPath.CompareAndSwap(oldPtr, &committed) {
			return mode, ep, rt, cost
		}
	}
}

func (e *Engine) computePathDecision(
	pr *peerRuntime, peerKey types.PublicKey, nowNano int64, cur autoPathState,
) (pathDecisionKind, types.Endpoint, mesh.Route, float64, autoPathState, bool) {
	directOnly := e.peerDirectOnly(peerKey)
	if relay := e.pinnedPeerRelay(peerKey); !relay.IsZero() && !directOnly {
		if plan, _, ok := e.resolveOutboundMeshPlan(peerKey); ok {
			return pathDecisionPeerMesh, types.Endpoint{}, plan.route, plan.route.TotalCostMs, cur, false
		}
		return pathDecisionNone, types.Endpoint{}, mesh.Route{}, 0, cur, false
	}
	bestQ, hasDirect := e.directPathQuality(pr, peerKey)
	if directOnly || e.fixedPeerTransport(pr) != "" {
		if hasDirect {
			return pathDecisionDirect, bestQ.Endpoint, mesh.Route{}, bestQ.RTTMillis, cur, false
		}
		return pathDecisionNone, types.Endpoint{}, mesh.Route{}, 0, cur, false
	}

	prevMode := cur.mode
	inHoldDown := cur.changedAtNano != 0 && nowNano >= cur.changedAtNano &&
		(nowNano-cur.changedAtNano) < int64(pathModeHoldDown)
	demotedNano := cur.demotedFromDirectNano

	meshRt, hasPeerRelay := e.meshRouter.LookupRelay(peerKey)
	centerRTT, centerCost, hasCenter := e.estimateCenterRelayCostMs(pr)

	bestRelayKind := pathDecisionNone
	bestRelayCost := 0.0
	bestRelayRTT := 0.0
	switch {
	case hasPeerRelay && hasCenter:
		pickCenter := centerCost <= meshRt.TotalCostMs
		switch prevMode {
		case pathDecisionCenterRelay:
			margin := max(relayToRelayMinMarginMs, centerCost*relayToRelayRelMargin)
			if meshRt.TotalCostMs+margin < centerCost && (!inHoldDown || isSevereRelaySwitchGap(centerCost, meshRt.TotalCostMs)) {
				pickCenter = false
			} else {
				pickCenter = true
			}
		case pathDecisionPeerMesh:
			margin := max(relayToRelayMinMarginMs, meshRt.TotalCostMs*relayToRelayRelMargin)
			if centerCost+margin < meshRt.TotalCostMs && (!inHoldDown || isSevereRelaySwitchGap(meshRt.TotalCostMs, centerCost)) {
				pickCenter = true
			} else {
				pickCenter = false
			}
		}
		if pickCenter {
			bestRelayKind = pathDecisionCenterRelay
			bestRelayCost = centerCost
			bestRelayRTT = centerRTT
		} else {
			bestRelayKind = pathDecisionPeerMesh
			bestRelayCost = meshRt.TotalCostMs
			bestRelayRTT = meshRt.TotalCostMs
		}
	case hasPeerRelay:
		bestRelayKind = pathDecisionPeerMesh
		bestRelayCost = meshRt.TotalCostMs
		bestRelayRTT = meshRt.TotalCostMs
	case hasCenter:
		bestRelayKind = pathDecisionCenterRelay
		bestRelayCost = centerCost
		bestRelayRTT = centerRTT
	}

	if hasDirect {
		directMeasured := bestQ.ObservedRTTMillis > 0 || bestQ.Endpoint.IsLAN
		if bestRelayKind == pathDecisionNone {
			next := nextAutoPathState(cur, pathDecisionDirect, nowNano, directMeasured, false, true)
			return pathDecisionDirect, bestQ.Endpoint, mesh.Route{}, bestQ.RTTMillis, next, true
		}
		directCost := bestQ.EffectiveCostMs
		onRelayFromDemotion := (prevMode == pathDecisionPeerMesh || prevMode == pathDecisionCenterRelay) && demotedNano != 0
		if onRelayFromDemotion {
			holdElapsed := nowNano >= demotedNano && (nowNano-demotedNano) >= int64(directRecoverHoldDown)
			directHealthy := directMeasured && directCost > 0 &&
				directCost <= bestRelayCost+relayToDirectExitMarginMs && bestQ.RoutingLossRate() < 0.05
			relaySeverelyWorse := directMeasured && directCost > 0 && bestRelayCost-directCost >= 50.0
			if (directHealthy && holdElapsed) || relaySeverelyWorse {
				next := nextAutoPathState(cur, pathDecisionDirect, nowNano, true, false, true)
				return pathDecisionDirect, bestQ.Endpoint, mesh.Route{}, bestQ.RTTMillis, next, true
			}
			next := nextAutoPathState(cur, bestRelayKind, nowNano, true, false, false)
			return bestRelayKind, types.Endpoint{}, meshRt, bestRelayRTT, next, true
		}

		entryMargin := max(directToRelayMinMarginMs, directCost*directToRelayRelMargin)
		if directCost > 0 && bestRelayCost+entryMargin < directCost {
			canDemoteNow := prevMode != pathDecisionDirect || !inHoldDown ||
				bestQ.RoutingLossRate() >= 0.08 || directCost-bestRelayCost >= 50.0
			if canDemoteNow {
				next := nextAutoPathState(cur, bestRelayKind, nowNano, true, true, false)
				return bestRelayKind, types.Endpoint{}, meshRt, bestRelayRTT, next, true
			}
		}
		next := nextAutoPathState(cur, pathDecisionDirect, nowNano, directMeasured, false, true)
		return pathDecisionDirect, bestQ.Endpoint, mesh.Route{}, bestQ.RTTMillis, next, true
	}

	if bestRelayKind != pathDecisionNone {
		next := nextAutoPathState(cur, bestRelayKind, nowNano, true, false, true)
		return bestRelayKind, types.Endpoint{}, meshRt, bestRelayRTT, next, true
	}
	next := nextAutoPathState(cur, pathDecisionNone, nowNano, false, false, true)
	return pathDecisionNone, types.Endpoint{}, mesh.Route{}, 0, next, true
}

func (e *Engine) ordinaryDataRoute(pr *peerRuntime) localDataPath {
	peerKey := pr.nodeKey
	decision, bestEp, _, _ := e.selectPathDecision(pr, peerKey)
	if decision == pathDecisionDirect {
		e.rememberPeerTransport(pr, bestEp.Proto)
		if p := e.fixedPeerTransport(pr); p != "" && p != bestEp.Proto {
			decision, bestEp, _, _ = e.selectPathDecision(pr, peerKey)
		}
	}
	path := localDataPath{decision: decision, ep: bestEp, ordinary: true}
	if decision == pathDecisionPeerMesh {
		if plan, _, ok := e.resolveOutboundMeshPlan(peerKey); ok {
			path.mesh = &plan
			path.ep = plan.endpoint
		}
	}
	return path
}

func (e *Engine) sendWireBatchOnPath(ctx context.Context, pr *peerRuntime, wirePkts [][]byte, decision pathDecisionKind, bestEp types.Endpoint, sameProtocol bool) {
	peerKey := pr.nodeKey
	inlineUDP := bestEp.Proto == types.ProtoUDP
	_, hasDeadline := ctx.Deadline()
	for attempts := 0; decision == pathDecisionDirect && e.pinnedPeerRelay(peerKey).IsZero() && ctx.Err() == nil && attempts < transport.MaxCandidatesPerPeer; attempts++ {
		if inlineUDP && bestEp.Proto != types.ProtoUDP {
			e.enqueueLocalStreamFrames(pr, wirePkts, nil, localDataPath{decision: decision, ep: bestEp, sameProtocol: sameProtocol})
			return
		}
		p := e.manualPeerTransport(peerKey)
		if !sameProtocol {
			p = e.fixedPeerTransport(pr)
		}
		if p != "" && bestEp.Proto != p {
			return
		}
		// UDP does not need a timer. On the first stream attempt, TCPDriver
		// already enforces a 5s write deadline (and 4s dial timeout) without
		// allocating a timerCtx per batch; allocate a shared deadline only when
		// retrying across backup candidates.
		if bestEp.Proto != types.ProtoUDP && !hasDeadline && attempts > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, outboundPeerWriteTimeout)
			defer cancel()
			hasDeadline = true
		}
		if !e.isRunning() {
			return
		}
		var deferred [][]byte
		sendPkts := wirePkts
		if bestEp.Proto == types.ProtoUDP {
			sendPkts, deferred = e.partitionWireBatchForMTU(pr, wirePkts, decision, bestEp)
			if len(sendPkts) == 0 {
				wirePkts = deferred
				break
			}
		}
		sent, err := e.sendSanitizedPeerBatchFor(ctx, peerKey, bestEp, sendPkts)
		e.recordDirectSent(peerKey, bestEp, sendPkts[:sent])
		remaining := sendPkts[sent:]
		if len(deferred) > 0 {
			wirePkts = append(remaining, deferred...)
		} else {
			wirePkts = remaining
		}
		if err != nil {
			if !e.hub.HasPeerLane(bestEp, peerKey, 0) {
				e.recordPeerSendFailure(peerKey, bestEp)
			}
			if len(wirePkts) == 0 {
				return
			}
			if sameProtocol {
				if bestEp = e.returnEndpoint(pr, bestEp); bestEp.Proto == "" {
					return
				}
				continue
			}
			decision, bestEp, _, _ = e.selectPathDecision(pr, peerKey)
			continue
		}
		if e.selector.RecordTx(peerKey, bestEp) {
			e.probePeerCandidates(peerKey, []types.Endpoint{bestEp}, false)
		}
		if len(wirePkts) == 0 {
			return
		}
		break
	}
	if inlineUDP {
		e.enqueueLocalStreamFrames(pr, wirePkts, nil, localDataPath{decision: decision, sameProtocol: sameProtocol, fallback: true})
		return
	}
	e.sendFallback(pr, wirePkts, decision, sameProtocol)
}

func (e *Engine) sendFallback(pr *peerRuntime, wirePkts [][]byte, decision pathDecisionKind, sameProtocol bool) {
	peerKey := pr.nodeKey
	if !e.isRunning() {
		return
	}
	if !e.pinnedPeerRelay(peerKey).IsZero() && !e.peerDirectOnly(peerKey) {
		meshPkts, _ := e.partitionWireBatchForMTU(pr, wirePkts, pathDecisionPeerMesh, types.Endpoint{})
		_, _ = e.sendViaPeerMeshBatch(peerKey, meshPkts)
		return
	}
	if sameProtocol {
		return
	}
	if e.peerDirectOnly(peerKey) || e.fixedPeerTransport(pr) != "" {
		if decision == pathDecisionNone {
			e.triggerCoordinatedHolePunch(pr)
		}
		return
	}

	if decision == pathDecisionCenterRelay {
		sent, _ := e.relayCli.SendBatch(peerKey, wirePkts)
		wirePkts = wirePkts[sent:]
		if len(wirePkts) == 0 {
			e.triggerCoordinatedHolePunch(pr)
			return
		}
	}
	if meshPkts, tooBig := e.partitionWireBatchForMTU(pr, wirePkts, pathDecisionPeerMesh, types.Endpoint{}); len(meshPkts) > 0 {
		sent, _ := e.sendViaPeerMeshBatch(peerKey, meshPkts)
		rem := meshPkts[sent:]
		if len(tooBig) > 0 {
			wirePkts = append(rem, tooBig...)
		} else {
			wirePkts = rem
		}
	}
	if len(wirePkts) > 0 && e.isRunning() && e.relayCli.canRelayData() {
		_, _ = e.relayCli.SendBatch(peerKey, wirePkts)
	}
	if e.isRunning() && (decision != pathDecisionPeerMesh || len(wirePkts) > 0) {
		e.triggerCoordinatedHolePunch(pr)
	}
}

func (e *Engine) recordDirectSent(peer types.PublicKey, endpoint types.Endpoint, packets [][]byte) {
	var bytes uint64
	for _, pkt := range packets {
		bytes += uint64(max(0, len(pkt)-protocol.DataWireOverhead))
	}
	if bytes != 0 {
		e.selector.RecordPathTraffic(peer, endpoint, bytes, 0)
	}
}

func (e *Engine) sendMeshHop(next types.PublicKey, frame protocol.MeshForward) error {
	ep, ok := e.meshHopEndpoint(next)
	if !ok {
		return errors.New("next-hop direct endpoint unavailable")
	}
	return e.sendMeshHopWithRetry(context.Background(), next, "", ep, frame, nil)
}

func (e *Engine) sendMeshHopAt(ctx context.Context, next types.PublicKey, ep types.Endpoint, frame protocol.MeshForward) (bound bool, err error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	signed, laneEP, boundConnID, err := e.encodeMeshHopLaneInto(nil, next, ep, frame)
	if err != nil {
		return false, err
	}
	if boundConnID != 0 {
		_, err := e.sendBoundPeerBatch(ctx, laneEP, boundConnID, next, [][]byte{signed})
		if err != nil && ctx.Err() == nil && laneEP == ep && !e.hub.HasPeerLane(ep, next, boundConnID) {
			e.recordPeerSendFailure(next, ep)
		}
		return true, err
	}
	_, err = e.sendSanitizedPeerBatchFor(ctx, next, laneEP, [][]byte{signed})
	return false, err
}

func (e *Engine) sendMeshHopWithRetry(ctx context.Context, next types.PublicKey, proto types.TransportProto, ep types.Endpoint, frame protocol.MeshForward, onRetry func()) error {
	bound, err := e.sendMeshHopAt(ctx, next, ep, frame)
	if err == nil || !bound || ctx.Err() != nil {
		return err
	}
	// The bound connection changed or closed. Try another verified endpoint,
	// keeping the requested protocol; a retried Ping cannot identify a sample.
	nextEP, ok := e.meshHopEndpointWithProto(next, proto)
	if !ok {
		return err
	}
	if onRetry != nil {
		onRetry()
	}
	_, err = e.sendMeshHopAt(ctx, next, nextEP, frame)
	return err
}

func (e *Engine) outboundMeshFrame(plan outboundMeshPlan, innerPkt []byte) protocol.MeshForward {
	return protocol.MeshForward{
		TTL:          protocol.DefaultHopTTL,
		StrictReturn: plan.strictReturn,
		Source:       e.cryptoMgr.LocalPublicKey(),
		Target:       plan.route.Destination,
		Route:        plan.remaining,
		Inner:        innerPkt,
	}
}

func (e *Engine) sendViaPeerMesh(dstPeer types.PublicKey, innerPkt []byte) error {
	return e.sendPeerMeshPacket(context.Background(), dstPeer, innerPkt, 0)
}

func (e *Engine) sendPeerMeshPacket(ctx context.Context, dstPeer types.PublicKey, innerPkt []byte, pinnedPingID uint64) error {
	plan, _, ok := e.resolveOutboundMeshPlan(dstPeer)
	if !ok {
		return errors.New("no multi-hop peer route available")
	}
	var onRetry func()
	if pinnedPingID != 0 {
		e.setMeshPingProbe(pinnedPingID, &meshRTTProbe{
			id: pinnedPingID, path: e.meshRTTPathForPlan(plan), sentAt: time.Now(),
		})
		onRetry = func() { e.setMeshPingProbe(pinnedPingID, nil) }
	}
	return e.sendMeshHopWithRetry(ctx, plan.nextHop, plan.proto, plan.endpoint, e.outboundMeshFrame(plan, innerPkt), onRetry)
}

func (e *Engine) sendReplyOverMeshReturn(dstPeer types.PublicKey, innerPkt []byte, preferred incomingSource, ret returnRoute) {
	if preferred == sourcePeerRelay && ret.hasMesh() && !e.hasLocalOutboundOverride(dstPeer) {
		if plan, ok := e.resolveReturnMeshPlan(dstPeer, ret); ok {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			err := e.sendMeshHopWithRetry(ctx, plan.nextHop, plan.proto, plan.endpoint, e.outboundMeshFrame(plan, innerPkt), nil)
			cancel()
			if err == nil {
				return
			}
		}
		if ret.strict {
			e.probeReturnFirstHop(ret.meshHops[0])
			return
		}
	}
	e.sendReplyOverMeshOrRelay(dstPeer, innerPkt, preferred)
}

func (e *Engine) sendReplyOverMeshOrRelay(dstPeer types.PublicKey, innerPkt []byte, preferred incomingSource) {
	if !e.pinnedPeerRelay(dstPeer).IsZero() {
		_ = e.sendViaPeerMesh(dstPeer, innerPkt)
		return
	}
	if preferred == sourcePeerRelay {
		if e.sendViaPeerMesh(dstPeer, innerPkt) == nil {
			return
		}
	}
	if e.relayCli.Send(dstPeer, innerPkt) == nil {
		return
	}
	_ = e.sendViaPeerMesh(dstPeer, innerPkt)
}

func isPublicRoutableIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	if types.IsOverlayAddr(ip) {
		return false
	}
	return true
}

func (e *Engine) effectiveCanRelay() bool {
	mode, enabled, _ := e.stateMgr.RelayPolicy()
	return e.canRelayWithPolicy(mode, enabled)
}

func (e *Engine) canRelayWithPolicy(mode types.RelayMode, enabled bool) bool {
	switch mode {
	case types.RelayModeOff:
		return false
	case types.RelayModeOn:
		return true
	}
	if enabled && mode == "" {
		return true
	}
	if kind, _, _, _ := e.natDetector.Snapshot(); kind == nat.KindPublic {
		return true
	}
	if len(e.portMapper.MappedEndpoints()) > 0 {
		return true
	}
	for _, proto := range types.PeerTransports() {
		if drv := e.hub.Driver(proto); drv != nil {
			if host, _, err := net.SplitHostPort(drv.LocalAddr()); err == nil {
				if ip, pErr := netip.ParseAddr(host); pErr == nil && isPublicRoutableIP(ip) && !e.isOverlayAddr(ip) {
					return true
				}
			}
		}
	}
	if len(e.hub.LocalPorts()) > 0 {
		snapshot := e.localHostIPs.load(enumerateLocalInterfaceIPs)
		if !snapshot.complete {
			// A failed refresh may retain public addresses from the previous network.
			return false
		}
		for _, ip := range snapshot.addrs {
			if isPublicRoutableIP(ip) && !e.isOverlayAddr(ip) {
				return true
			}
		}
	}
	return false
}

func (e *Engine) allowRelayBandwidth(nBytes int, maxMbps float64) bool {
	if maxMbps <= 0 {
		return true
	}
	rateBytesPerSec := maxMbps * 125000.0
	burst := rateBytesPerSec * 0.25
	if burst < 65536 {
		burst = 65536
	}

	now := time.Now()
	e.rlMu.Lock()
	defer e.rlMu.Unlock()

	if e.rlLastRefill.IsZero() {
		e.rlTokens = burst
		e.rlLastRefill = now
	} else {
		elapsed := now.Sub(e.rlLastRefill).Seconds()
		if elapsed > 0 {
			e.rlTokens += elapsed * rateBytesPerSec
			if e.rlTokens > burst {
				e.rlTokens = burst
			}
			e.rlLastRefill = now
		}
	}

	need := float64(nBytes)
	if e.rlTokens < need {
		return false
	}
	e.rlTokens -= need
	return true
}
