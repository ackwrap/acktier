package engine

import (
	"context"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	mtuProbeMinInterval = 15 * time.Second
	mtuProbeTTL         = 10 * time.Second
)

var pmtudProbeSteps = [...]int{1400, 1360}

type probedPathMTU struct {
	ep  types.Endpoint
	mtu int
}

type pendingMTUProbe struct {
	targetMTU int
	ep        types.Endpoint
	sentAt    time.Time
}

// effectivePeerMTU returns the safe inner IP MTU for peer pr based on its
// active transport path and endpoint-bound verified PMTUD probes.
func (e *Engine) effectivePeerMTU(pr *peerRuntime) int {
	tunMTU := e.tunDev.MTU()
	if tunMTU <= 0 {
		tunMTU = tun.MinPathMTU
	}
	if tunMTU <= tun.MinPathMTU || pr == nil {
		return tunMTU
	}
	decision, bestEp, _, _ := e.peekPathDecision(pr, pr.nodeKey)
	return e.pathMTUForDecision(pr, decision, bestEp, tunMTU)
}

// A reply can be pinned to an observed path even when automatic selection
// would prefer a different one. Do not use that other path's verified MTU.
func (e *Engine) returnPathMTU(pr *peerRuntime, route returnRoute) int {
	mtu := e.tunDev.MTU()
	if mtu <= 0 {
		mtu = tun.MinPathMTU
	}
	if route.hasMesh() {
		if route.strict && streamMeshOnly(route.meshHops[:route.meshLen]) {
			return min(mtu, protocol.MaxFrameSize-protocol.DataWireOverhead-protocol.MeshDatagramOverhead(int(route.meshLen)))
		}
		return min(mtu, tun.MinPathMTU)
	}
	if route.hasDirect() {
		ep := e.returnEndpoint(pr, route.direct)
		if ep.Proto == "" {
			return min(mtu, tun.MinPathMTU)
		}
		return e.pathMTUForDecision(pr, pathDecisionDirect, ep, mtu)
	}
	return e.effectivePeerMTU(pr)
}

func (e *Engine) clampReturnMSS(pr *peerRuntime, route returnRoute, p pktutil.ParsedPacket, raw []byte) {
	if p.Proto != pktutil.ProtoTCP || p.TCPFlags&pktutil.TCPFlagSYN == 0 {
		return
	}
	limit := e.returnPathMTU(pr, route)
	var ep types.Endpoint
	first := pr
	var path []types.PeerRouteHop
	switch {
	case route.hasDirect():
		ep = e.returnEndpoint(pr, route.direct)
	case route.hasMesh():
		hop := route.meshHops[0]
		ep, _ = e.meshHopEndpointWithProto(hop.Target, hop.Proto)
		first = e.getPeerRuntime(hop.Target)
		path = route.meshHops[:route.meshLen]
	default:
		mode, best, _, _ := e.peekPathDecision(pr, pr.nodeKey)
		if mode == pathDecisionDirect {
			ep = best
		} else if mode == pathDecisionPeerMesh {
			if plan, _, ok := e.resolveOutboundMeshPlan(pr.nodeKey); ok {
				ep, first = plan.endpoint, e.getPeerRuntime(plan.nextHop)
				path = make([]types.PeerRouteHop, len(plan.route.Hops))
				for i, key := range plan.route.Hops {
					path[i].Target = key
					if i > 0 && i <= len(plan.remaining) {
						path[i].Proto = plan.remaining[i-1].Proto
					}
				}
			}
		}
	}
	wireBudget := e.localDatagramBudget(first, ep)
	for i := 1; i < len(path); i++ {
		budget := e.remoteDatagramBudget(path[i-1], path[i])
		if budget > 0 && (wireBudget <= 0 || budget < wireBudget) {
			wireBudget = budget
		}
	}
	if wireBudget > 0 {
		carrierMTU := wireBudget - protocol.DataWireOverhead
		if len(path) > 0 {
			carrierMTU -= protocol.MeshDatagramOverhead(len(path))
		}
		if carrierMTU > 0 {
			limit = min(limit, carrierMTU)
		}
	}
	pktutil.ClampTCPMSS(raw, limit)
}

func (e *Engine) pathMTUForDecision(pr *peerRuntime, decision pathDecisionKind, bestEp types.Endpoint, tunMTU int) int {
	if tunMTU <= tun.MinPathMTU || pr == nil {
		return tunMTU
	}
	switch decision {
	case pathDecisionDirect:
		// Stream carriers (TCP/HY2/AnyTLS) segment transparently at outer transport level.
		if bestEp.Proto != types.ProtoUDP {
			return tunMTU
		}
		if probed := pr.pathMTU.Load(); probed != nil && probed.ep == bestEp && probed.mtu > tun.MinPathMTU {
			return min(probed.mtu, tunMTU)
		}
		return tun.MinPathMTU
	case pathDecisionCenterRelay:
		// Center relay runs over TLS/TCP stream; no outer UDP fragmentation limit.
		return tunMTU
	case pathDecisionPeerMesh:
		hops := e.configuredPeerRoute(pr.nodeKey)
		if streamMeshOnly(hops) && hops[len(hops)-1].Target == pr.nodeKey {
			return min(tunMTU, protocol.MaxFrameSize-protocol.DataWireOverhead-protocol.MeshDatagramOverhead(len(hops)))
		}
		return tun.MinPathMTU
	default:
		// Unverified paths stay conservatively at MinPathMTU.
		return tun.MinPathMTU
	}
}

// partitionWireBatchForMTU splits wirePkts into packets that fit the target
// path's MTU and oversized packets that must be preserved for a wider fallback
// (such as Center Relay over TLS/TCP). Zero alloc when all packets fit.
func (e *Engine) partitionWireBatchForMTU(pr *peerRuntime, wirePkts [][]byte, decision pathDecisionKind, bestEp types.Endpoint) (fit [][]byte, oversized [][]byte) {
	tunMTU := e.tunDev.MTU()
	if tunMTU <= tun.MinPathMTU || len(wirePkts) == 0 {
		return wirePkts, nil
	}
	effMTU := e.pathMTUForDecision(pr, decision, bestEp, tunMTU)
	if effMTU >= tunMTU {
		return wirePkts, nil
	}
	maxWire := effMTU + protocol.DataWireOverhead
	allFit := true
	for _, pkt := range wirePkts {
		if len(pkt) > maxWire {
			allFit = false
			break
		}
	}
	if allFit {
		return wirePkts, nil
	}
	fit = make([][]byte, 0, len(wirePkts))
	for _, pkt := range wirePkts {
		if len(pkt) <= maxWire {
			fit = append(fit, pkt)
		} else {
			oversized = append(oversized, pkt)
		}
	}
	return fit, oversized
}

func (e *Engine) resetPeerPathMTU(pr *peerRuntime) {
	if pr == nil {
		return
	}
	pr.pathMTU.Store(nil)
	pr.lastMTUProbeNano.Store(0)
}

// maybeProbePeerMTU is called ONLY after round-trip verification (PacketPong)
// so large padded probes are never reflected to unverified UDP addresses.
func (e *Engine) maybeProbePeerMTU(pr *peerRuntime, peer types.PublicKey, ep types.Endpoint) {
	if pr == nil || ep.Proto != types.ProtoUDP || ep.Addr == "" || !e.isRunning() {
		return
	}
	tunMTU := e.tunDev.MTU()
	if tunMTU <= tun.MinPathMTU {
		return
	}
	curMTU := 0
	if probed := pr.pathMTU.Load(); probed != nil && probed.ep == ep {
		curMTU = probed.mtu
		if curMTU >= tunMTU {
			return
		}
	}
	now := time.Now()
	nowNano := now.UnixNano()
	prev := pr.lastMTUProbeNano.Load()
	if prev != 0 && nowNano-prev < int64(mtuProbeMinInterval) {
		return
	}
	if !pr.lastMTUProbeNano.CompareAndSwap(prev, nowNano) {
		return
	}
	localPub := e.cryptoMgr.LocalPublicKey()
	for _, targetMTU := range pmtudProbeSteps {
		if targetMTU > tunMTU {
			targetMTU = tunMTU
		}
		if targetMTU <= tun.MinPathMTU || targetMTU <= curMTU {
			continue
		}
		probeID := cryptoRandUint64()
		pr.mtuProbeMu.Lock()
		if pr.pendingMTUProbes == nil {
			pr.pendingMTUProbes = make(map[uint64]pendingMTUProbe, 4)
		}
		for id, ent := range pr.pendingMTUProbes {
			if now.Sub(ent.sentAt) > mtuProbeTTL {
				delete(pr.pendingMTUProbes, id)
			}
		}
		pr.pendingMTUProbes[probeID] = pendingMTUProbe{targetMTU: targetMTU, ep: ep, sentAt: now}
		pr.mtuProbeMu.Unlock()

		probe := protocol.MTUProbe{
			Sender:    localPub,
			ProbeID:   probeID,
			TargetMTU: uint16(targetMTU),
			SentAt:    now.Unix(),
		}
		pkt, err := protocol.EncodeMTUProbe(probe, peer, e.cryptoMgr.SignMeshHop)
		if err != nil {
			continue
		}
		_ = e.sendPeerPacket(context.Background(), ep, pkt)
	}
}

func (e *Engine) handleIncomingMTUProbe(pkt []byte, srcEp types.Endpoint, srcMode incomingSource) {
	if srcMode != sourceDirect || srcEp.Addr == "" {
		return
	}
	probe, err := protocol.DecodeMTUProbeWithVerifier(pkt, e.cryptoMgr.VerifyMeshHop)
	if err != nil {
		return
	}
	now := time.Now().Unix()
	if probe.SentAt < now-30 || probe.SentAt > now+30 {
		return
	}
	pr := e.getPeerRuntime(probe.Sender)
	if pr == nil || !e.pinnedPeerRelay(probe.Sender).IsZero() || !e.allowInboundPeerPing(pr) {
		return
	}
	ack := protocol.MTUProbe{
		Sender:    e.cryptoMgr.LocalPublicKey(),
		ProbeID:   probe.ProbeID,
		TargetMTU: probe.TargetMTU,
		SentAt:    now,
	}
	reply, err := protocol.EncodeMTUProbeAck(ack, probe.Sender, e.cryptoMgr.SignMeshHop)
	if err != nil {
		return
	}
	_ = e.sendPeerPacket(context.Background(), srcEp, reply)
}

func (e *Engine) handleIncomingMTUProbeAck(pkt []byte, srcEp types.Endpoint, srcMode incomingSource) {
	if srcMode != sourceDirect || srcEp.Addr == "" {
		return
	}
	ack, err := protocol.DecodeMTUProbeAckWithVerifier(pkt, e.cryptoMgr.VerifyMeshHop)
	if err != nil {
		return
	}
	pr := e.getPeerRuntime(ack.Sender)
	if pr == nil {
		return
	}
	now := time.Now()
	pr.mtuProbeMu.Lock()
	ent, ok := pr.pendingMTUProbes[ack.ProbeID]
	if ok {
		delete(pr.pendingMTUProbes, ack.ProbeID)
	}
	pr.mtuProbeMu.Unlock()
	if !ok || ent.ep != srcEp || ent.targetMTU != int(ack.TargetMTU) || now.Sub(ent.sentAt) > mtuProbeTTL {
		return
	}
	next := &probedPathMTU{ep: srcEp, mtu: ent.targetMTU}
	for {
		cur := pr.pathMTU.Load()
		if cur != nil && cur.ep == srcEp && cur.mtu >= ent.targetMTU {
			return
		}
		if pr.pathMTU.CompareAndSwap(cur, next) {
			return
		}
	}
}
