package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/mesh"
	"github.com/ackwrap/acktier/internal/daemon/nat"
	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

const centerRelayPenaltyMs = 6.0
const outboundPeerWriteTimeout = 5 * time.Second

type peerRuntime struct {
	firstTransport       atomic.Pointer[types.TransportProto]
	lastLoadTraffic      uint64          // Owned by maintenanceLoop.
	lastLoadProbe        time.Time       // Owned by maintenanceLoop.
	nodeKey              types.PublicKey // Immutable; a new key gets a new peerRuntime.
	mu                   sync.RWMutex
	meta                 types.PeerNode
	lastHandshake        time.Time
	lastPunch            time.Time
	lastDirectChallenge  time.Time
	lastInboundPingWin   time.Time
	inboundPingCount     int
	outboundProbeWindow  peerProbeWindow
	lastPeerRelayRx      time.Time
	lastRTTMicros        int64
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
	tcpFlows             tcpFlowTable // Owned by the TUN read loop.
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

func (e *Engine) recomputeMeshRoutes() {
	e.meshRouteMu.Lock()
	defer e.meshRouteMu.Unlock()
	links := e.collectDirectLinks()
	e.mu.RLock()
	peers := make([]types.PeerNode, len(e.netMap.Peers))
	copy(peers, e.netMap.Peers)
	e.mu.RUnlock()
	if pins := e.peerRelays.Load(); pins != nil && len(*pins) != 0 {
		e.meshRouter.RecomputeWithPins(links, peers, *pins)
	} else {
		e.meshRouter.Recompute(links, peers)
	}
}

func (e *Engine) collectDirectLinks() []types.PeerLink {
	e.mu.RLock()
	peers := make([]*peerRuntime, 0, len(e.peersByKey))
	for _, peer := range e.peersByKey {
		peers = append(peers, peer)
	}
	e.mu.RUnlock()

	var out []types.PeerLink
	for _, peer := range peers {
		k := peer.nodeKey
		if q, ok := e.directPathQuality(peer, k); ok {
			rttMs := q.RTTMillis
			if rttMs <= 0 {
				rttMs = 5.0
			}
			out = append(out, types.PeerLink{
				Target:          k,
				RTTMillis:       rttMs,
				JitterMillis:    q.JitterMillis,
				LossRate:        q.LossRate,
				Proto:           q.Endpoint.Proto,
				Delivery:        q.Delivery,
				ReverseDelivery: q.ReverseDelivery,
				Load:            q.Load,
				ReverseLoad:     q.ReverseLoad,
			})
		}
	}
	return out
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

func (e *Engine) selectPathDecision(pr *peerRuntime, peerKey types.PublicKey) (pathDecisionKind, types.Endpoint, mesh.Route, float64) {
	directOnly := e.peerDirectOnly(peerKey)
	if relay := e.pinnedPeerRelay(peerKey); !relay.IsZero() && !directOnly {
		if route, ok := e.meshRouter.LookupVia(peerKey, relay); ok {
			return pathDecisionPeerMesh, types.Endpoint{}, route, route.TotalCostMs
		}
		return pathDecisionNone, types.Endpoint{}, mesh.Route{}, 0
	}
	bestQ, hasDirect := e.directPathQuality(pr, peerKey)
	if directOnly || e.fixedPeerTransport(pr) != "" {
		if hasDirect {
			return pathDecisionDirect, bestQ.Endpoint, mesh.Route{}, bestQ.RTTMillis
		}
		return pathDecisionNone, types.Endpoint{}, mesh.Route{}, 0
	}

	meshRt, hasPeerRelay := e.meshRouter.LookupRelay(peerKey)
	centerRTT, centerCost, hasCenter := e.estimateCenterRelayCostMs(pr)

	bestRelayKind := pathDecisionNone
	bestRelayCost := 0.0
	bestRelayRTT := 0.0
	if hasPeerRelay && hasCenter {
		if centerCost < meshRt.TotalCostMs {
			bestRelayKind = pathDecisionCenterRelay
			bestRelayCost = centerCost
			bestRelayRTT = centerRTT
		} else {
			bestRelayKind = pathDecisionPeerMesh
			bestRelayCost = meshRt.TotalCostMs
			bestRelayRTT = meshRt.TotalCostMs
		}
	} else if hasPeerRelay {
		bestRelayKind = pathDecisionPeerMesh
		bestRelayCost = meshRt.TotalCostMs
		bestRelayRTT = meshRt.TotalCostMs
	} else if hasCenter {
		bestRelayKind = pathDecisionCenterRelay
		bestRelayCost = centerCost
		bestRelayRTT = centerRTT
	}

	if hasDirect {
		if hasPeerRelay && pr != nil {
			pr.mu.RLock()
			peerPrefersMesh := !pr.lastPeerRelayRx.IsZero() && time.Since(pr.lastPeerRelayRx) < 15*time.Second
			pr.mu.RUnlock()
			if peerPrefersMesh {
				return pathDecisionPeerMesh, types.Endpoint{}, meshRt, meshRt.TotalCostMs
			}
		}
		if bestRelayKind != pathDecisionNone && bestQ.EffectiveCostMs > 0 && bestRelayCost+10.0 < bestQ.EffectiveCostMs {
			return bestRelayKind, types.Endpoint{}, meshRt, bestRelayRTT
		}
		return pathDecisionDirect, bestQ.Endpoint, mesh.Route{}, bestQ.RTTMillis
	}

	if bestRelayKind != pathDecisionNone {
		return bestRelayKind, types.Endpoint{}, meshRt, bestRelayRTT
	}
	return pathDecisionNone, types.Endpoint{}, mesh.Route{}, 0
}

func (e *Engine) sendWireBatch(pr *peerRuntime, wirePkts [][]byte, flows []uint64) {
	peerKey := pr.nodeKey
	decision, bestEp, _, _ := e.selectPathDecision(pr, peerKey)
	if decision == pathDecisionDirect {
		e.rememberPeerTransport(pr, bestEp.Proto)
		if p := e.fixedPeerTransport(pr); p != "" && p != bestEp.Proto {
			decision, bestEp, _, _ = e.selectPathDecision(pr, peerKey)
		}
	}
	if decision == pathDecisionDirect && bestEp.Proto == types.ProtoTCP && len(flows) != 0 {
		now := time.Now()
		concurrent := pr.tcpFlows.observe(flows, now)
		if e.sendTCPFlowBatch(pr, bestEp, wirePkts, flows, now, concurrent) {
			return
		}
	}
	e.sendWireBatchOnPath(context.Background(), pr, wirePkts, decision, bestEp, false)
}

func (e *Engine) sendWireBatchOnPath(ctx context.Context, pr *peerRuntime, wirePkts [][]byte, decision pathDecisionKind, bestEp types.Endpoint, sameProtocol bool) {
	peerKey := pr.nodeKey
	_, hasDeadline := ctx.Deadline()
	for attempts := 0; decision == pathDecisionDirect && e.pinnedPeerRelay(peerKey).IsZero() && ctx.Err() == nil && attempts < transport.MaxCandidatesPerPeer; attempts++ {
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
		sent, err := e.sendSanitizedPeerBatch(ctx, bestEp, sendPkts)
		e.recordDirectSent(peerKey, bestEp, sendPkts[:sent])
		remaining := sendPkts[sent:]
		if len(deferred) > 0 {
			wirePkts = append(remaining, deferred...)
		} else {
			wirePkts = remaining
		}
		if err != nil {
			e.selector.RecordSendFailure(peerKey, bestEp)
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
	signed, boundConnID, err := e.encodeMeshHopInto(nil, next, ep, frame)
	if err != nil {
		return err
	}
	if boundConnID != 0 {
		_, err = e.sendBoundPeerBatch(context.Background(), ep, boundConnID, next, [][]byte{signed})
		if err == nil {
			return nil
		}
		// Bound connection changed or closed; fall back to an authenticated frame on the new path.
		e.selector.RecordSendFailure(next, ep)
		ep, ok = e.meshHopEndpoint(next)
		if !ok {
			return err
		}
		signed, boundConnID, err = e.encodeMeshHopInto(nil, next, ep, frame)
		if err != nil {
			return err
		}
		if boundConnID != 0 {
			_, err = e.sendBoundPeerBatch(context.Background(), ep, boundConnID, next, [][]byte{signed})
			return err
		}
	}
	return e.sendPeerPacket(context.Background(), ep, signed)
}

func (e *Engine) sendViaPeerMesh(dstPeer types.PublicKey, innerPkt []byte) error {
	rt, ok := e.outboundMeshRelay(dstPeer)
	if !ok {
		return errors.New("no multi-hop peer route available")
	}
	return e.sendMeshHop(rt.NextHop, protocol.MeshForward{
		TTL: protocol.DefaultHopTTL, Source: e.cryptoMgr.LocalPublicKey(), Target: dstPeer, Inner: innerPkt,
	})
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
	st := e.stateMgr.Get()
	switch st.RelayMode {
	case types.RelayModeOff:
		return false
	case types.RelayModeOn:
		return true
	}
	if st.CanRelay && st.RelayMode == "" {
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
		for _, ip := range localInterfaceIPs() {
			if isPublicRoutableIP(ip) && !e.isOverlayAddr(ip) {
				return true
			}
		}
	}
	return false
}

func (e *Engine) allowRelayBandwidth(nBytes int) bool {
	maxMbps := e.stateMgr.Get().MaxRelayMbps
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
