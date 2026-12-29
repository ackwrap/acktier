package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/crypto"
	"github.com/ackwrap/acktier/internal/daemon/nat"
	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

type incomingSource byte

const (
	sourceDirect incomingSource = iota
	sourcePeerRelay
	sourceCenterRelay
)

// sendPlainPacketToOverlay is invoked by the userspace Subnet/Exit Gateway to return reply L3 packets to overlay peers.
func (e *Engine) sendPlainPacketToOverlay(plainPkt []byte) {
	if !e.isRunning() {
		return
	}
	dstIP, ok := tun.ExtractDstIP(plainPkt)
	if !ok {
		return
	}
	e.mu.RLock()
	pr := e.peersByIP[dstIP]
	e.mu.RUnlock()
	if pr == nil {
		return
	}
	parsed, ok := e.pktFilter.ParseAllowedOutbound(plainPkt)
	if !ok {
		return
	}
	reply := e.returnPaths.outbound(pr, parsed)
	e.clampReturnMSS(pr, reply, parsed, plainPkt)
	e.encryptAndDispatchToPeer(pr, plainPkt, reply)
}

func (e *Engine) encryptAndDispatchToPeer(pr *peerRuntime, pkt []byte, reply returnRoute) {
	if wire := e.sealOutboundPacket(nil, pr, pkt, nil); wire != nil {
		e.sendDataBatch(pr, [][]byte{wire}, nil, reply)
	}
}

func (e *Engine) sealOutboundPacket(dst []byte, pr *peerRuntime, pkt []byte, proxyReply *returnRoute) []byte {
	peerKey := pr.nodeKey
	var sendSealed func([]byte)
	if proxyReply != nil {
		// The stream can close (e.g. after sending RST) before the handshake.
		sendSealed = func(wire []byte) {
			if e.getPeerRuntime(peerKey) == pr {
				e.sendDataBatch(pr, [][]byte{wire}, nil, *proxyReply)
			}
		}
	}
	wirePkt, err := e.cryptoMgr.SealOrQueuePacketInto(dst, peerKey, pkt, sendSealed)
	if err == nil {
		pr.txBytes.Add(uint64(len(pkt)))
		return wirePkt
	}

	if !errors.Is(err, crypto.ErrNoActiveSession) {
		return nil
	}
	if proxyReply != nil && proxyReply.hasMesh() {
		if init := e.startMissingPeerHandshake(pr, handshakeRetryInterval); init != nil {
			e.sendReplyOverMeshReturn(peerKey, init, sourcePeerRelay, *proxyReply)
		}
		return nil
	}
	e.wakePayloadPaths(pr)
	if init := e.startMissingPeerHandshake(pr, handshakeRetryInterval); init != nil {
		e.triggerCoordinatedHolePunch(pr)
		e.sendControlOrProbeToPeer(pr, init)
	}
	return nil
}

// A restarted receiver can recover even when its application only listens.
// The undecryptable frame does not prove identity; it can only prompt the
// ordinary authenticated handshake on a path already associated with the peer.
func (e *Engine) recoverMissingPeerSession(peerKey types.PublicKey, srcEp types.Endpoint, srcMode incomingSource, relaySrc types.PublicKey, meshRet returnRoute) {
	if srcMode != sourceDirect && (relaySrc != peerKey || e.peerDirectOnly(peerKey)) {
		return
	}
	if !e.allowInboundPeerRoute(peerKey, srcMode, meshRet) {
		return
	}
	pr := e.getPeerRuntime(peerKey)
	if pr == nil {
		return
	}
	if srcMode == sourceDirect && !e.selector.HasVerifiedEndpoint(peerKey, srcEp) {
		// The peer's dialed stream can have a different source port
		// from its already verified listener.
		srcEp, _, _ = e.selector.BestEndpoint(peerKey)
		if srcEp.Addr == "" && !e.relayCli.Connected() {
			if _, ok := e.meshRouter.LookupRelay(peerKey); !ok {
				return
			}
		}
	}

	initPkt := e.startMissingPeerHandshake(pr, handshakeRetryInterval)
	if initPkt == nil {
		return
	}
	if srcEp.Addr != "" && srcMode == sourceDirect {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if e.sendPeerPacket(ctx, srcEp, initPkt) == nil {
			return
		}
	}
	if !e.peerDirectOnly(peerKey) {
		e.sendReplyOverMeshReturn(peerKey, initPkt, srcMode, meshRet)
	}
}

func (e *Engine) flushQueuedPackets(pr *peerRuntime, peerKey types.PublicKey, queued []crypto.QueuedPacket) {
	for _, packet := range queued {
		ipPkt := packet.Plain
		if !e.isRunning() || !e.allowQueuedPacket(pr, ipPkt) {
			continue
		}
		if wirePkt, err := e.cryptoMgr.SealPacket(peerKey, ipPkt); err == nil {
			pr.txBytes.Add(uint64(len(ipPkt)))
			if packet.SendSealed != nil {
				packet.SendSealed(wirePkt)
				continue
			}
			var reply returnRoute
			if parsed, parseErr := pktutil.Parse(ipPkt); parseErr == nil {
				reply = e.returnPaths.outbound(pr, parsed)
			}
			e.sendDataBatch(pr, [][]byte{wirePkt}, nil, reply)
		}
	}
}

// RegisterUDPConn installs the direct UDP transport. Native sockets can lend
// their receive buffers when the local packet device also supports borrowing.
func (e *Engine) RegisterUDPConn(conn net.PacketConn) {
	if udp, native := conn.(*net.UDPConn); native && tun.AcceptsBorrowedPackets(e.tunDev) {
		e.hub.Register(transport.NewBorrowingUDPDriver(udp, e.OnTransportPacket, e.OnTransportPacketBatch))
		return
	}
	e.hub.Register(transport.NewUDPDriver(conn, e.OnTransportPacket))
}

// OnTransportPacket processes a direct wire frame. The device may retain its
// decrypted packet unless it has opted in to receiving borrowed buffers.
func (e *Engine) OnTransportPacket(pkt []byte, srcEp types.Endpoint) {
	if e.disableUDP && srcEp.Proto.UsesUDP() {
		return
	}
	e.handleIncomingWirePacket(pkt, srcEp, sourceDirect, types.PublicKey{}, 0)
}

func (e *Engine) handleCenterRelayedPacket(src types.PublicKey, inner []byte) {
	e.handleIncomingWirePacket(inner, types.Endpoint{}, sourceCenterRelay, src, 0)
}

func (e *Engine) handleIncomingWirePacket(pkt []byte, srcEp types.Endpoint, srcMode incomingSource, relaySrc types.PublicKey, connID uint64) {
	e.handleIncomingWirePacketWithReturn(pkt, srcEp, srcMode, relaySrc, returnRoute{}, connID)
}

func (e *Engine) handleIncomingWirePacketWithReturn(pkt []byte, srcEp types.Endpoint, srcMode incomingSource, relaySrc types.PublicKey, meshRet returnRoute, connID uint64) {
	if srcMode == sourceDirect && srcEp.Proto == types.ProtoUDP {
		if protocol.IsSTUNPacket(pkt) {
			e.handleStandardSTUNReply(pkt, srcEp)
			return
		}
		if pType, _, _, err := protocol.ParseHeader(pkt); err == nil && pType == protocol.PacketNATProbeReply {
			e.handleNativeNATProbeReply(pkt, srcEp)
			return
		}
	}
	lease := e.controlUntil.Load()
	if lease == nil || !time.Now().Before(*lease) {
		if srcMode == sourceDirect && e.isDecentralizedJoining() {
			if pType, _, _, err := protocol.ParseHeader(pkt); err == nil && pType == protocol.PacketPolicySnapshot {
				e.handlePolicySnapshotPacket(pkt, srcEp)
				return
			}
		}
		if srcMode == sourceDirect && e.hasControlBootstrap() {
			e.handleBootstrapWirePacket(pkt, srcEp, connID)
		}
		return
	}
	pType, _, _, err := protocol.ParseHeader(pkt)
	if err != nil {
		return
	}

	switch pType {
	case protocol.PacketMeshCircuitData, protocol.PacketMeshBound, protocol.PacketMeshFast, protocol.PacketMeshForward:
		item, relayOK, localSrc, localInner, localRet, localOK := e.processInboundMeshFrameCached(pkt, pType, srcEp, srcMode, connID, lease, nil)
		if localOK {
			e.handleIncomingWirePacketWithReturn(localInner, types.Endpoint{}, sourcePeerRelay, localSrc, localRet, 0)
		} else if relayOK {
			e.relayQueues.enqueueFramesFrom(e, srcEp.Proto, item.nextPeer, []queuedRelayFrame{item})
		}

	case protocol.PacketMeshCircuitSetup:
		if srcMode == sourceDirect {
			e.handleMeshCircuitSetup(pkt, srcEp, connID)
		}

	case protocol.PacketMeshBind:
		e.handleIncomingMeshBind(pkt, srcEp, srcMode, connID)

	case protocol.PacketMTUProbe:
		e.handleIncomingMTUProbe(pkt, srcEp, srcMode)

	case protocol.PacketMTUProbeAck:
		e.handleIncomingMTUProbeAck(pkt, srcEp, srcMode)

	case protocol.PacketPathLoad:
		if srcMode == sourceDirect {
			e.handlePathLoadFrame(pkt, srcEp)
		}

	case protocol.PacketPolicyDigest:
		e.handlePolicyDigestPacket(pkt, srcEp, srcMode, relaySrc, meshRet)

	case protocol.PacketPolicySnapshot:
		e.handlePolicySnapshotPacket(pkt, srcEp)

	case protocol.PacketHandshakeInit:
		_, hsSender, _, _, _, hsErr := protocol.DecodeHandshakePacket(pkt)
		if hsErr != nil {
			return
		}
		if srcMode != sourceDirect && (e.peerDirectOnly(relaySrc) || hsSender != relaySrc) {
			return
		}
		if !e.allowInboundPeerRoute(hsSender, srcMode, meshRet) {
			return
		}
		peerKey, ackPkt, queued, err := e.cryptoMgr.HandleHandshakeInit(pkt)
		if err != nil {
			if errors.Is(err, crypto.ErrConcurrentHandshake) && srcMode == sourcePeerRelay && meshRet.strict && meshRet.hasMesh() {
				e.sendReplyOverMeshReturn(peerKey, ackPkt, srcMode, meshRet)
			}
			return
		}
		pr := e.getPeerRuntime(peerKey)
		if pr == nil {
			return
		}
		if srcMode == sourceDirect && srcEp.Addr != "" {
			e.authenticateInboundStream(srcEp, connID, peerKey)
			_ = e.sendPeerPacket(context.Background(), srcEp, ackPkt)
			e.onAuthenticatedInboundDirectRx(pr, peerKey, srcEp)
		} else {
			e.sendReplyOverMeshReturn(peerKey, ackPkt, srcMode, meshRet)
		}
		e.flushQueuedPackets(pr, peerKey, queued)

	case protocol.PacketHandshakeAck:
		_, hsSender, _, _, _, hsErr := protocol.DecodeHandshakePacket(pkt)
		if hsErr != nil {
			return
		}
		if srcMode != sourceDirect && (e.peerDirectOnly(relaySrc) || hsSender != relaySrc) {
			return
		}
		if !e.allowInboundPeerRoute(hsSender, srcMode, meshRet) {
			return
		}
		peerKey, queued, err := e.cryptoMgr.HandleHandshakeAck(pkt)
		if err != nil {
			return
		}
		pr := e.getPeerRuntime(peerKey)
		if pr == nil {
			return
		}
		if srcMode == sourceDirect && srcEp.Addr != "" {
			e.authenticateInboundStream(srcEp, connID, peerKey)
			// HandshakeAck consumed our ephemeral `pending` secret -> proves round-trip reachability!
			_, _, hadBefore := e.selector.BestEndpoint(peerKey)
			e.selector.RecordRx(peerKey, srcEp, 0)
			if !hadBefore {
				e.recomputeMeshRoutes()
				e.requestImmediateHeartbeat()
				go e.probePeerCalibrationBurst(peerKey, []types.Endpoint{srcEp})
			}
		}
		e.flushQueuedPackets(pr, peerKey, queued)

	case protocol.PacketData:
		if plainIP, peerKey := e.acceptInboundDataPeerWithReturn(pkt, srcEp, srcMode, relaySrc, meshRet); plainIP != nil {
			if srcMode == sourceDirect && connID != 0 {
				e.authenticateInboundStream(srcEp, connID, peerKey)
			}
			e.writeLocalIPPacket(plainIP, lease)
		}

	case protocol.PacketPunchCoord:
		// PunchCoord is ONLY accepted over Relay/Mesh AND MUST carry a valid per-peer HMAC + fresh monotonic timestamp!
		if srcMode == sourceDirect {
			return
		}
		localPub := e.cryptoMgr.LocalPublicKey()
		sender, isReply, peerNATKind, peerStep, txNano, peerEps, err := protocol.DecodeAndVerifyPunchCoord(pkt, localPub, e.cryptoMgr.VerifyControl)
		if err != nil || relaySrc != sender {
			return
		}
		pr := e.getPeerRuntime(sender)
		if pr == nil || !e.pinnedPeerRelay(sender).IsZero() || !e.cryptoMgr.AcceptPunchCoordTimestamp(sender, txNano) {
			return
		}

		// A punch hint can be a subset of the control map. Repeated hints
		// must not alternately withdraw/re-add candidates and clear backoff.
		e.selector.SetCandidates(sender, peerEps)
		if !isReply {
			kind, step, _, _ := e.natDetector.Snapshot()
			myEps := e.collectLocalEndpoints()
			replyCoord, err := protocol.EncodeAuthPunchCoord(localPub, sender, true, byte(kind), step, time.Now().UnixNano(), myEps, func(data []byte) ([protocol.ControlAuthTagSize]byte, error) {
				return e.cryptoMgr.SignControl(sender, data)
			})
			if err == nil {
				e.sendReplyOverMeshOrRelay(sender, replyCoord, srcMode)
			}
		}

		pr.mu.Lock()
		canBurst := time.Since(pr.lastPunch) >= 1500*time.Millisecond
		if canBurst {
			pr.lastPunch = time.Now()
		}
		pr.mu.Unlock()
		if canBurst {
			go e.executePunchBurst(sender, peerEps, nat.Kind(peerNATKind), peerStep, true)
		}

	case protocol.PacketPing:
		localPub := e.cryptoMgr.LocalPublicKey()
		_, sender, probeID, txNano, request, authOK, err := protocol.DecodeAndVerifyProbePacket(pkt, localPub, e.cryptoMgr.VerifyControl)
		if err != nil || !authOK {
			// Silently drop unauthenticated Ping packets to prevent amplification and state pollution!
			return
		}
		if srcMode != sourceDirect && relaySrc != sender {
			return
		}
		msgAge := time.Since(time.Unix(0, txNano))
		if msgAge > 30*time.Second || msgAge < -30*time.Second {
			return
		}
		pr := e.getPeerRuntime(sender)
		if pr == nil {
			return
		}
		if !e.allowInboundPeerRoute(sender, srcMode, meshRet) {
			return
		}
		if request == peerDiagnosticRequest && !e.allowPeerTransport(sender, srcEp, srcMode) {
			return
		}
		if request == streamLaneProbe || request == streamFastLaneProbe {
			if srcMode != sourceDirect || connID == 0 || (srcEp.Proto != types.ProtoTCP && srcEp.Proto != types.ProtoAnyTLS) ||
				!e.allowPeerTransport(sender, srcEp, srcMode) {
				return
			}
			if ep, ok := e.selector.SanitizeEndpoint(srcEp); ok && e.hub.AcceptLaneChallenge(ep, connID, sender, request == streamFastLaneProbe) {
				if pong, err := e.buildAuthProbe(protocol.PacketPong, sender, probeID, txNano, request); err == nil {
					_ = e.hub.SendConnPacket(context.Background(), ep, connID, pong)
					e.onStreamLaneReady(sender, ep, connID)
				}
			}
			return
		}
		if !e.allowInboundPeerPing(pr) {
			return
		}
		if request == pathLoadRequest {
			if srcMode == sourceDirect && srcEp.Addr != "" {
				e.replyPathLoad(srcEp, sender, probeID, txNano)
			}
			return
		}
		obs := ""
		if srcMode == sourceDirect && srcEp.Addr != "" {
			obs = srcEp.Addr
			if connID != 0 {
				e.authenticateInboundStream(srcEp, connID, sender)
			}
			e.onAuthenticatedInboundDirectRx(pr, sender, srcEp)
			if request == pathDeliveryRequest || request == pathDeliveryLegacyRequest {
				report := e.selector.PathDeliveryReport(sender, srcEp)
				report.HasSent = request == pathDeliveryRequest
				obs = encodePathDeliveryReport(obs, report)
			}
		}
		pong, err := e.buildAuthProbe(protocol.PacketPong, sender, probeID, txNano, obs)
		if err != nil {
			return
		}
		if srcMode == sourceDirect && srcEp.Addr != "" {
			if request == peerDiagnosticRequest && e.hub.HasPeerLane(srcEp, sender, 0) {
				_, _ = e.sendSanitizedPeerBatchFor(context.Background(), sender, srcEp, [][]byte{pong})
			} else {
				_ = e.sendPeerPacket(context.Background(), srcEp, pong)
			}
			e.maybeSendMeshBind(pr, sender, srcEp)
		} else if !relaySrc.IsZero() {
			e.sendReplyOverMeshReturn(sender, pong, srcMode, meshRet)
		}

	case protocol.PacketNATProbeReply:
		if srcMode != sourceDirect || srcEp.Proto != types.ProtoUDP {
			return
		}
		e.handleNativeNATProbeReply(pkt, srcEp)

	case protocol.PacketPong:
		localPub := e.cryptoMgr.LocalPublicKey()
		_, sender, probeID, txNano, observation, authOK, err := protocol.DecodeAndVerifyProbePacket(pkt, localPub, e.cryptoMgr.VerifyControl)
		if err != nil || !authOK {
			return
		}
		// A peer Pong must bind to an active outbound probe ID.
		if srcMode != sourceDirect && (relaySrc != sender || e.peerDirectOnly(sender)) {
			return
		}
		if !e.allowInboundPeerRoute(sender, srcMode, meshRet) {
			return
		}
		pr := e.getPeerRuntime(sender)
		if pr == nil {
			return
		}

		rtt := time.Since(time.Unix(0, txNano))
		if rtt < 0 || rtt > peerProbeReplyTTL {
			return
		}
		if observation == streamLaneProbe || observation == streamFastLaneProbe {
			if srcMode == sourceDirect && e.allowPeerTransport(sender, srcEp, srcMode) &&
				e.hub.ConfirmLaneProbe(srcEp, connID, sender, probeID) {
				e.hub.MarkStreamAuthenticated(srcEp, connID)
				if srcEp.Proto == types.ProtoAnyTLS {
					e.sendMeshBindOnConn(sender, srcEp, connID, false)
				}
			}
			return
		}

		if srcMode == sourceDirect && srcEp.Addr != "" {
			if count, span, ok := decodePathLoadReport(observation); ok {
				e.selector.CompletePathLoad(sender, srcEp, probeID, count, span)
				return
			}
			prevQ, hadBefore := e.selector.BestQualityForProto(sender, srcEp.Proto)
			boundRTT, validProbe, exactMatch := e.selector.ValidateProbeDelivery(sender, srcEp, probeID, connID, peerProbeReplyTTL, decodePathDeliveryReport(observation))
			if !validProbe {
				return // Reject unsolicited or replayed Pong that does not match an outbound probe!
			}
			e.authenticateInboundStream(srcEp, connID, sender)
			e.maybeSendMeshBind(pr, sender, srcEp)
			if exactMatch {
				e.maybeProbePeerMTU(pr, sender, srcEp)
			}
			pr.mu.Lock()
			pr.lastRTTMicros = boundRTT.Microseconds()
			if !hadBefore && srcEp.Proto == types.ProtoUDP {
				pr.recordUDPPunchReplyLocked(probeID, srcEp)
			}
			pr.mu.Unlock()

			wanChanged := false
			if srcEp.Proto == types.ProtoUDP {
				if peerAddr, err := netip.ParseAddrPort(srcEp.Addr); err == nil {
					if observedLocal, ok := parseObservedPeerAddr(observation); ok {
						wasRelay := e.effectiveCanRelay()
						prevWAN := e.natDetector.MappedEndpoints()
						e.natDetector.RecordPeerObservation(
							netip.AddrPortFrom(peerAddr.Addr().Unmap(), peerAddr.Port()),
							observedLocal,
							localInterfaceIPs(),
							e.hub.LocalPortNums()[types.ProtoUDP],
						)
						wanChanged = e.natDetector.MappedEndpoints() != prevWAN || (!wasRelay && e.effectiveCanRelay())
					}
				}
			}

			e.recomputeMeshRoutes()
			if !hadBefore || prevQ.ObservedRTTMillis <= 0 || wanChanged {
				e.requestImmediateHeartbeat()
			}
		} else {
			if srcMode == sourcePeerRelay {
				if probe, ok := pr.takeMeshProbe(probeID); ok {
					e.recordPeerMeshRTT(pr, probe)
					return
				}
			}
			// A relayed diagnostic Pong must match the sender's outstanding Ping.
			e.pingMu.Lock()
			w, hasWaiter := e.pingWaiters[probeID]
			matchedWaiter := hasWaiter && w.peerKey == sender
			if matchedWaiter && srcMode == sourcePeerRelay && w.meshProbe != nil {
				consumed := w
				consumed.meshProbe = nil
				e.pingWaiters[probeID] = consumed
			}
			e.pingMu.Unlock()
			if !matchedWaiter {
				return
			}
			if srcMode == sourceCenterRelay {
				pr.mu.Lock()
				pr.lastRTTMicros = rtt.Microseconds()
				sampleUs := max(rtt.Microseconds(), 50)
				if previous := pr.lastCenterRelayRTTUs.Load(); previous > 0 {
					sampleUs = (previous*3 + sampleUs) / 4
				}
				pr.lastCenterRelayRTTUs.Store(sampleUs)
				pr.mu.Unlock()
			} else if srcMode == sourcePeerRelay && w.meshProbe != nil {
				e.recordPeerMeshRTT(pr, *w.meshProbe)
			}
		}

		// Only a verified reply to an outstanding probe confirms liveness.
		if e.icmpSimulation.enabled() {
			pr.mu.Lock()
			if pr.meta.Online {
				pr.echoHealth.confirmed = time.Now()
			}
			pr.mu.Unlock()
		}
		via := "relay"
		ep := "relay"
		if srcMode == sourceDirect && srcEp.Addr != "" {
			via = "direct-" + string(srcEp.Proto)
			ep = srcEp.Addr
		} else if srcMode == sourcePeerRelay {
			via = "peer-relay"
			if !e.pinnedPeerRelay(sender).IsZero() {
				if rt, ok := e.outboundMeshRelay(sender); ok && len(rt.Hops) > 0 {
					_, names := e.meshRouter.AllRoutes()
					ep = formatHopNames(rt.Hops, names)
				}
			}
			if ep == "relay" {
				if rt, ok := e.meshRouter.Lookup(sender); ok && len(rt.Hops) > 0 {
					_, names := e.meshRouter.AllRoutes()
					ep = formatHopNames(rt.Hops, names)
				} else {
					ep = "mesh"
				}
			}
		}
		e.pingMu.Lock()
		w, ok := e.pingWaiters[probeID]
		e.pingMu.Unlock()
		if ok && w.peerKey == sender {
			select {
			case w.ch <- pingReply{via: via, ep: ep}:
			default:
			}
		}
	}
}

func (e *Engine) handleNativeNATProbeReply(pkt []byte, srcEp types.Endpoint) {
	reply, ok := protocol.DecodeNATProbeReply(pkt)
	source, err := netip.ParseAddrPort(srcEp.Addr)
	if !ok || err != nil || reply.FromAlternate || reply.AlternateSent {
		return
	}
	source = netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
	rtt, target, ok := e.consumePendingSTUN(reply.Token, source)
	if !ok {
		return
	}
	e.applySTUNObservation(target, source, reply.Mapped, rtt)
}

func (e *Engine) handleStandardSTUNReply(pkt []byte, srcEp types.Endpoint) {
	txID, mapped, ok := protocol.DecodeSTUNBindingResponse(pkt)
	if !ok {
		return
	}
	source, err := netip.ParseAddrPort(srcEp.Addr)
	if err != nil {
		return
	}
	source = netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
	rtt, target, ok := e.consumePendingStandardSTUN(txID, source)
	if !ok {
		return
	}
	e.applySTUNObservation(target, source, mapped, rtt)
}

func (e *Engine) applySTUNObservation(target nat.STUNTarget, source, mapped netip.AddrPort, rtt time.Duration) {
	wasRelay := e.effectiveCanRelay()
	prevWAN := e.natDetector.MappedEndpoints()
	e.natDetector.RecordObservation(target, source, mapped, rtt, localInterfaceIPs(), e.hub.LocalPortNums()[types.ProtoUDP])
	if e.natDetector.MappedEndpoints() != prevWAN || (!wasRelay && e.effectiveCanRelay()) {
		e.requestImmediateHeartbeat()
	}
}

func parseObservedPeerAddr(observation string) (netip.AddrPort, bool) {
	if observation == "" {
		return netip.AddrPort{}, false
	}
	raw, _, _ := strings.Cut(observation, "|")
	ap, err := netip.ParseAddrPort(strings.TrimSpace(raw))
	if err != nil || !ap.IsValid() || ap.Port() == 0 {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}
