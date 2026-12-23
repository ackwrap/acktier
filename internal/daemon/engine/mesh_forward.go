package engine

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

var relayBatchBufPool = sync.Pool{
	New: func() any {
		return new([maxOutboundBatch][outboundWireBufSize]byte)
	},
}

func (e *Engine) initMeshSeq() {
	var b [8]byte
	_, _ = rand.Read(b[:])
	// Random 48-bit non-zero starting seed for legacy HMAC/Bind sequence numbers.
	seed := (binary.BigEndian.Uint64(b[:]) & ((1 << 48) - 1)) | 1
	e.meshSeq.Store(seed)
}

func (e *Engine) maybeSendMeshBind(pr *peerRuntime, peer types.PublicKey, ep types.Endpoint) {
	if pr == nil || ep.Addr == "" {
		return
	}
	_, hasStream := e.hub.BoundStreamTxConnID(ep, peer)
	_, _, canBindStream := e.hub.StreamConnInfo(ep)
	if pr.meshFastTxReady.Load() && (!canBindStream || hasStream) {
		return
	}
	now := time.Now().UnixNano()
	prev := pr.lastMeshBindNano.Load()
	if prev != 0 && now-prev < int64(250*time.Millisecond) {
		return
	}
	if !pr.lastMeshBindNano.CompareAndSwap(prev, now) {
		return
	}
	e.sendMeshBind(peer, ep, false)
}

func (e *Engine) sendMeshBind(peer types.PublicKey, ep types.Endpoint, isAck bool) {
	e.sendMeshBindOnConn(peer, ep, 0, isAck)
}

func (e *Engine) handleIncomingMeshBind(pkt []byte, srcEp types.Endpoint, srcMode incomingSource, srcConnID uint64) {
	if srcMode != sourceDirect || srcEp.Addr == "" {
		return
	}
	bind, err := protocol.DecodeMeshBindWithVerifier(pkt, e.cryptoMgr.VerifyMeshHop)
	if err != nil {
		return
	}
	pr := e.getPeerRuntime(bind.Sender)
	if pr == nil {
		return
	}
	if bind.HasEKM {
		id, ekm, ok := e.hub.StreamConnInfoForID(srcEp, srcConnID)
		if !ok || srcConnID == 0 || id != srcConnID || bind.EKMProof != protocol.HashMeshBindEKM(ekm) {
			return
		}
	}
	if !e.cryptoMgr.AcceptMeshHop(bind.Sender, time.Unix(0, bind.SentAt).Unix(), bind.Sequence) {
		return
	}
	ok, rotated := e.cryptoMgr.AcceptMeshBind(bind.Sender, bind.SentAt, bind.TxSalt)
	if !ok {
		return
	}
	if rotated {
		// A new peer key generation needs another confirmation of our salt.
		pr.meshFastTxReady.Store(false)
	}
	e.authenticateInboundStream(srcEp, srcConnID, bind.Sender)
	e.onAuthenticatedInboundDirectRx(pr, bind.Sender, srcEp)

	txAlreadyBound := false
	if bind.HasEKM {
		if e.hub.BindStreamRx(srcEp, srcConnID, bind.Sender) && bind.IsAck {
			e.hub.BindStreamTx(srcEp, srcConnID, bind.Sender)
		}
		txAlreadyBound = e.hub.IsStreamConnTxBound(srcEp, srcConnID, bind.Sender)
	}
	if bind.IsAck {
		pr.meshFastTxReady.Store(true)
		return
	}
	e.sendMeshBindOnConn(bind.Sender, srcEp, srcConnID, true)
	if rotated || (bind.HasEKM && !txAlreadyBound) {
		e.sendMeshBindOnConn(bind.Sender, srcEp, srcConnID, false)
	}
}

func (e *Engine) nextHopForMeshFrame(frame protocol.MeshForward) (types.PublicKey, types.Endpoint, bool) {
	if frame.TTL == 0 || frame.Target == frame.Previous || frame.Target == frame.Source {
		return types.PublicKey{}, types.Endpoint{}, false
	}
	if ep, ok := e.transitHopEndpoint(frame.Target, "", frame.Inner); ok {
		return frame.Target, ep, true
	}
	lookup := func() (types.PublicKey, types.Endpoint, bool) {
		rt, ok := e.meshRouter.LookupForward(frame.Target, frame.Source, frame.Previous, int(frame.TTL))
		if !ok {
			return types.PublicKey{}, types.Endpoint{}, false
		}
		ep, ok := e.transitHopEndpoint(rt.NextHop, "", frame.Inner)
		return rt.NextHop, ep, ok
	}
	next, ep, ok := lookup()
	if ok || next.IsZero() {
		return next, ep, ok
	}

	// The snapshot may still contain a failed or expired local hop.
	// Recheck under the lock so concurrent packets share the refresh.
	e.meshRouteMu.Lock()
	defer e.meshRouteMu.Unlock()
	next, ep, ok = lookup()
	if ok || next.IsZero() {
		return next, ep, ok
	}
	e.recomputeMeshRoutesLocked()
	e.requestImmediateHeartbeat()
	if next, ep, ok = lookup(); ok {
		return next, ep, true
	}
	return types.PublicKey{}, types.Endpoint{}, false
}

// encodeMeshHopInto encodes a mesh hop for next over ep using the fastest mutually confirmed wire format:
//   - PacketMeshCircuitData (no per-packet MAC) on an authorized plain UDP/TCP path;
//   - PacketMeshBound (0 MAC, 68B header) when ep is mutually EKM-bound to next on exact boundConnID;
//   - PacketMeshFast (full-frame AES-256-GMAC with a directional key) when next confirmed MeshBind;
//   - PacketMeshForward (legacy full-frame HMAC-SHA256) otherwise.
func (e *Engine) encodeMeshHopInto(dst []byte, next types.PublicKey, ep types.Endpoint, frame protocol.MeshForward) ([]byte, uint64, error) {
	wire, _, connID, err := e.encodeMeshHopLaneInto(dst, next, ep, frame)
	return wire, connID, err
}

func (e *Engine) encodeMeshHopLaneInto(dst []byte, next types.PublicKey, ep types.Endpoint, frame protocol.MeshForward) ([]byte, types.Endpoint, uint64, error) {
	prio, slot := protocol.ClassifyWireFrame(frame.Inner)
	laneConnID, laneAddr, isBound := e.hub.SelectPeerConn(ep, next, prio, slot)
	laneEP := ep
	if laneAddr != "" {
		laneEP.Addr = laneAddr
	}
	if wire, connID, err := e.encodeMeshCircuitOnConn(dst, next, laneEP, laneConnID, frame); wire != nil || err != nil {
		return wire, laneEP, connID, err
	}
	if isBound && laneConnID != 0 {
		wire, err := protocol.EncodeMeshBoundInto(dst, frame)
		return wire, laneEP, laneConnID, err
	}
	frame.Previous = e.cryptoMgr.LocalPublicKey()
	frame.SentAt = time.Now().Unix()
	if pr := e.getPeerRuntime(next); pr != nil && pr.meshFastTxReady.Load() {
		if wire, err := e.cryptoMgr.EncodeMeshFast(dst, next, frame, false); wire != nil || err != nil {
			return wire, laneEP, 0, err
		}
	}
	frame.Sequence = e.meshSeq.Add(1)
	wire, err := protocol.EncodeMeshForwardWithSigner(frame, next, e.cryptoMgr.SignMeshHop)
	return wire, laneEP, 0, err
}

// reencodeMeshRelayFrame re-encodes an inbound relay frame for next over ep, updating PacketMeshFast in place with zero payload copy when possible.
func (e *Engine) reencodeMeshRelayFrame(rawPkt []byte, inType protocol.PacketType, dst []byte, next types.PublicKey, ep types.Endpoint, frame protocol.MeshForward) ([]byte, uint64, error) {
	circuitDst := dst
	if inType == protocol.PacketMeshCircuitData {
		circuitDst = rawPkt
	}
	if wire, connID, err := e.encodeMeshCircuit(circuitDst, next, ep, frame); wire != nil || err != nil {
		return wire, connID, err
	}
	if connID, ok := e.hub.BoundStreamTxConnID(ep, next); ok {
		wire, err := protocol.EncodeMeshBoundInto(dst, frame)
		return wire, connID, err
	}
	frame.Previous = e.cryptoMgr.LocalPublicKey()
	frame.SentAt = time.Now().Unix()
	if pr := e.getPeerRuntime(next); pr != nil && pr.meshFastTxReady.Load() {
		inPlace := inType == protocol.PacketMeshFast && len(frame.Route) == 0 && len(frame.Return) == 0 &&
			len(rawPkt) >= protocol.HeaderMinSize && rawPkt[3]&(protocol.MeshFlagSourceRoute|protocol.MeshFlagReturnRoute) == 0
		if inPlace {
			dst = rawPkt
		}
		if wire, err := e.cryptoMgr.EncodeMeshFast(dst, next, frame, inPlace); wire != nil || err != nil {
			return wire, 0, err
		}
	}
	frame.Sequence = e.meshSeq.Add(1)
	wire, err := protocol.EncodeMeshForwardWithSigner(frame, next, e.cryptoMgr.SignMeshHop)
	return wire, 0, err
}

func (e *Engine) sendViaPeerMeshBatch(dstPeer types.PublicKey, innerPkts [][]byte) (int, error) {
	if len(innerPkts) == 0 {
		return 0, nil
	}
	if !e.isRunning() {
		return 0, errors.New("data plane is not authorized")
	}
	plan, _, ok := e.resolveOutboundMeshPlan(dstPeer)
	if !ok {
		return 0, errors.New("no multi-hop peer route available")
	}
	return e.sendViaPeerMeshPlan(dstPeer, plan, innerPkts)
}

func (e *Engine) sendViaPeerMeshPlan(dstPeer types.PublicKey, plan outboundMeshPlan, innerPkts [][]byte) (int, error) {
	if len(innerPkts) > 0 {
		e.recordMeshPayloadHop(plan.nextHop, innerPkts[0])
	}
	if len(innerPkts) == 0 {
		return 0, nil
	}
	if !e.isRunning() {
		return 0, errors.New("data plane is not authorized")
	}
	nextHop := plan.nextHop
	localPub := e.cryptoMgr.LocalPublicKey()
	bufs := relayBatchBufPool.Get().(*[maxOutboundBatch][outboundWireBufSize]byte)
	defer relayBatchBufPool.Put(bufs)

	var batch [maxOutboundBatch][]byte
	totalSent := 0
	for attempts := 0; totalSent < len(innerPkts) && attempts < transport.MaxCandidatesPerPeer; attempts++ {
		if !e.isRunning() {
			return totalSent, errors.New("data plane is not authorized")
		}
		ep, ok := e.usableMeshHopEndpoint(nextHop, plan.proto)
		if !ok {
			e.probePeerProtoCandidates(nextHop, plan.proto)
			return totalSent, errors.New("next-hop direct endpoint unavailable")
		}
		chunk := min(len(innerPkts)-totalSent, maxOutboundBatch)
		count := 0
		var batchConnID uint64
		batchEP := ep
		for i := range chunk {
			frame := protocol.MeshForward{
				TTL:          protocol.DefaultHopTTL,
				StrictReturn: plan.strictReturn,
				Source:       localPub,
				Target:       dstPeer,
				Route:        plan.remaining,
				Inner:        innerPkts[totalSent+i],
			}
			encoded, laneEP, connID, err := e.encodeMeshHopLaneInto(bufs[i][:], nextHop, ep, frame)
			if err != nil {
				if count == 0 {
					return totalSent, err
				}
				break
			}
			if count == 0 {
				batchConnID = connID
				batchEP = laneEP
			} else if connID != batchConnID || laneEP != batchEP {
				// Flush contiguous lane sub-batches cleanly without mixing distinct connections.
				break
			}
			batch[count] = encoded
			count++
		}
		ctx := context.Background()
		var cancel context.CancelFunc
		if batchEP.Proto != types.ProtoUDP {
			ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		}
		var sent int
		var err error
		if batchConnID != 0 {
			sent, err = e.sendBoundPeerBatch(ctx, batchEP, batchConnID, nextHop, batch[:count])
		} else {
			sent, err = e.sendSanitizedPeerBatchFor(ctx, nextHop, batchEP, batch[:count])
		}
		if cancel != nil {
			cancel()
		}
		totalSent += sent
		if err != nil {
			if batchEP == ep && !e.hub.HasPeerLane(ep, nextHop, batchConnID) {
				e.recordPeerSendFailure(nextHop, ep)
			}
			continue
		}
		attempts = -1 // Reset failure attempt budget on successful chunk progress.
	}
	if totalSent < len(innerPkts) {
		return totalSent, errors.New("mesh batch send incomplete")
	}
	return totalSent, nil
}

type queuedRelayFrame struct {
	localPeer    *peerRuntime
	localPath    *localDataPath
	localFlow    uint64
	nextPeer     types.PublicKey
	ep           types.Endpoint
	forcedProto  types.TransportProto
	inProto      types.TransportProto // Incoming hop's transport, used to rebuild the return trail on retry.
	connID       uint64
	priority     bool
	unmetered    bool // local exitstream frame, bounded by its sender's in-flight budget
	flowSlot     uint8
	enqueuedNano int64
	wire         []byte
	frame        protocol.MeshForward // Outbound frame with remaining downstream Route for nextPeer.
	retryFrame   protocol.MeshForward // Pre-advance frame retained for fallback re-selection if next-hop write fails.
	poolBuf      *[outboundWireBufSize]byte
	lease        *time.Time
}

type inboundOpenScratch struct {
	dsts   [maxInboundBatch][]byte
	peers  [maxInboundBatch]types.PublicKey
	plains [maxInboundBatch][]byte
	errs   [maxInboundBatch]error
}

var inboundOpenScratchPool = sync.Pool{
	New: func() any { return new(inboundOpenScratch) },
}

// OnTransportPacketBatch processes complete frames from one receive endpoint.
// It can coalesce validated local data and batch mesh sends by next hop.
func (e *Engine) OnTransportPacketBatch(pkts [][]byte, srcEp types.Endpoint, connID uint64) {
	lease := e.controlUntil.Load()
	if len(pkts) == 0 || (e.disableUDP && srcEp.Proto.UsesUDP()) {
		return
	}
	if lease == nil || !time.Now().Before(*lease) {
		for _, pkt := range pkts {
			if srcEp.Proto == types.ProtoUDP {
				if protocol.IsSTUNPacket(pkt) {
					e.handleStandardSTUNReply(pkt, srcEp)
					continue
				}
				if pType, _, _, err := protocol.ParseHeader(pkt); err == nil && pType == protocol.PacketNATProbeReply {
					e.handleNativeNATProbeReply(pkt, srcEp)
					continue
				}
			}
			if e.isDecentralizedJoining() {
				if pType, _, _, err := protocol.ParseHeader(pkt); err == nil && pType == protocol.PacketPolicySnapshot {
					e.handlePolicySnapshotPacket(pkt, srcEp)
					continue
				}
			}
			if e.hasControlBootstrap() {
				e.handleBootstrapWirePacket(pkt, srcEp, connID)
			}
		}
		return
	}
	if len(pkts) == 1 {
		e.handleIncomingWirePacket(pkts[0], srcEp, sourceDirect, types.PublicKey{}, connID)
		return
	}

	var rxCache inboundBatchCache
	if e.kernelGateway != nil {
		rxCache.beginKernel(e, lease)
		defer rxCache.flushKernel(e)
	}
	defer rxCache.flush()

	writer, _ := e.tunDev.(tun.PacketBatchWriter)
	if writer != nil && !tun.AcceptsBorrowedPackets(e.tunDev) {
		writer = nil
	}
	asyncWrite := e.tunWriteCh != nil && writer != nil
	if asyncWrite && len(pkts) >= 4 && len(pkts) <= maxInboundBatch {
		if e.tryFastInboundDataBatch(pkts, srcEp, connID, lease, &rxCache) {
			return
		}
	}
	e.handleSlowInboundBatch(pkts, srcEp, connID, lease, writer, asyncWrite, &rxCache)
}

func inboundDataRun(pkts [][]byte) int {
	n := 0
	for _, p := range pkts {
		if n == maxInboundBatch || len(p) < protocol.HeaderMinSize || len(p) > outboundWireBufSize || protocol.PacketType(p[2]) != protocol.PacketData {
			break
		}
		n++
	}
	return n
}

func (e *Engine) tryFastInboundDataBatch(pkts [][]byte, srcEp types.Endpoint, connID uint64, lease *time.Time, rxCache *inboundBatchCache) bool {
	if !e.isRunning() {
		return true
	}
	for _, pkt := range pkts {
		if len(pkt) < protocol.HeaderMinSize || len(pkt) > outboundWireBufSize || protocol.PacketType(pkt[2]) != protocol.PacketData {
			return false
		}
	}
	rxBatch := tunWriteBatchPool.Get().(*tunWriteBatch)
	sc := inboundOpenScratchPool.Get().(*inboundOpenScratch)
	nPkts := len(pkts)
	for i := range nPkts {
		sc.dsts[i] = rxBatch.bufs[i][protocol.DataHeaderSize:protocol.DataHeaderSize]
	}
	e.cryptoMgr.OpenPacketBatchInto(pkts, sc.dsts[:nPkts], sc.peers[:nPkts], sc.plains[:nPkts], sc.errs[:nPkts])
	authed := false
	var lastPeer types.PublicKey
	for i := range nPkts {
		if plain := e.acceptDecryptedInboundDataCached(sc.peers[i], sc.plains[i], sc.errs[i], srcEp, sourceDirect, types.PublicKey{}, rxCache); plain != nil {
			authed = true
			lastPeer = sc.peers[i]
			end := protocol.DataHeaderSize + len(plain)
			rxBatch.packets[rxBatch.count] = rxBatch.bufs[i][:end:end]
			rxBatch.count++
		}
	}
	clear(sc.dsts[:nPkts])
	clear(sc.plains[:nPkts])
	clear(sc.errs[:nPkts])
	inboundOpenScratchPool.Put(sc)
	if authed && connID != 0 {
		e.authenticateInboundStream(srcEp, connID, lastPeer)
	}
	if rxBatch.count == 0 {
		tunWriteBatchPool.Put(rxBatch)
		return true
	}
	rxBatch.lease = lease
	select {
	case e.tunWriteCh <- rxBatch:
	case <-e.closedCh:
		clear(rxBatch.packets[:rxBatch.count])
		rxBatch.count = 0
		rxBatch.lease = nil
		tunWriteBatchPool.Put(rxBatch)
	}
	return true
}

func (e *Engine) handleSlowInboundBatch(pkts [][]byte, srcEp types.Endpoint, connID uint64, lease *time.Time, writer tun.PacketBatchWriter, asyncWrite bool, rxCache *inboundBatchCache) {
	var relayItems [maxOutboundBatch]queuedRelayFrame
	var relayNextPeer types.PublicKey
	relayCount := 0
	var meshLocalSrcs [maxInboundBatch]types.PublicKey
	var meshLocalInners [maxInboundBatch][]byte
	var meshLocalReturns [maxInboundBatch]returnRoute
	meshLocalCount := 0
	var meshCache meshRelayBatchCache
	flushMeshLocal := func() {
		if meshLocalCount == 0 {
			return
		}
		e.deliverRelayedInnerBatch(sourcePeerRelay, meshLocalSrcs[:meshLocalCount], meshLocalInners[:meshLocalCount], meshLocalReturns[:meshLocalCount], lease)
		clear(meshLocalInners[:meshLocalCount])
		clear(meshLocalReturns[:meshLocalCount])
		meshLocalCount = 0
	}
	flushRelay := func() {
		if relayCount == 0 {
			return
		}
		e.relayQueues.enqueueFramesFrom(e, srcEp.Proto, relayNextPeer, relayItems[:relayCount])
		clear(relayItems[:relayCount])
		relayCount = 0
	}
	var incoming [maxInboundBatch][]byte
	var rxBatch *tunWriteBatch
	count := 0
	flushTUN := func() {
		if asyncWrite {
			if rxBatch == nil || rxBatch.count == 0 {
				return
			}
			b := rxBatch
			rxBatch = nil
			b.lease = lease
			select {
			case e.tunWriteCh <- b:
			case <-e.closedCh:
				clear(b.packets[:b.count])
				b.count = 0
				b.lease = nil
				tunWriteBatchPool.Put(b)
			}
			return
		}
		if count == 0 {
			return
		}
		// A control update can invalidate earlier packets while processing
		// the burst. Do not release queued data under a different snapshot.
		if e.controlUntil.Load() == lease && time.Now().Before(*lease) {
			_ = writer.WritePacketBatch(incoming[:count], protocol.DataHeaderSize)
		}
		count = 0
	}
	defer func() {
		if rxBatch != nil {
			clear(rxBatch.packets[:rxBatch.count])
			rxBatch.count = 0
			rxBatch.lease = nil
			tunWriteBatchPool.Put(rxBatch)
		}
		for i := range relayCount {
			relayItems[i].release()
		}
	}()

	for index := 0; index < len(pkts); {
		if asyncWrite {
			n := inboundDataRun(pkts[index:])
			if n >= 4 {
				flushMeshLocal()
				flushTUN()
				e.tryFastInboundDataBatch(pkts[index:index+n], srcEp, connID, lease, rxCache)
				index += n
				continue
			}
		}
		pkt := pkts[index]
		index++
		if srcEp.Proto == types.ProtoUDP && protocol.IsSTUNPacket(pkt) {
			e.handleStandardSTUNReply(pkt, srcEp)
			continue
		}
		pType, _, _, err := protocol.ParseHeader(pkt)
		if err != nil {
			continue
		}
		if pType == protocol.PacketData && (writer != nil || rxCache.kernelLease != nil) {
			flushMeshLocal()
			if !e.isRunning() {
				return
			}
			if writer == nil {
				if plain := e.acceptInboundDataCached(pkt, srcEp, sourceDirect, types.PublicKey{}, rxCache); plain != nil {
					if connID != 0 {
						e.authenticateInboundStream(srcEp, connID, rxCache.lastPeerKey)
					}
					e.writeLocalIPPacket(plain, lease)
				}
				continue
			}
			if asyncWrite && len(pkt) <= outboundWireBufSize {
				if rxBatch == nil {
					rxBatch = tunWriteBatchPool.Get().(*tunWriteBatch)
				}
				slot := &rxBatch.bufs[rxBatch.count]
				if plain := e.acceptInboundDataIntoCached(slot[protocol.DataHeaderSize:protocol.DataHeaderSize], pkt, srcEp, sourceDirect, types.PublicKey{}, rxCache); plain != nil {
					end := protocol.DataHeaderSize + len(plain)
					rxBatch.packets[rxBatch.count] = slot[:end:end]
					rxBatch.count++
					if rxBatch.count == maxInboundBatch {
						flushTUN()
					}
				}
				continue
			}
			if asyncWrite {
				// Oversized jumbo frame (> 2 KiB): keep strict FIFO order through tunWriteCh
				// with an owned slice rather than bypassing the async queue.
				if plain := e.acceptInboundDataCached(pkt, srcEp, sourceDirect, types.PublicKey{}, rxCache); plain != nil {
					if rxBatch == nil {
						rxBatch = tunWriteBatchPool.Get().(*tunWriteBatch)
					}
					owned := make([]byte, protocol.DataHeaderSize+len(plain))
					copy(owned[protocol.DataHeaderSize:], plain)
					rxBatch.packets[rxBatch.count] = owned
					rxBatch.count++
					if rxBatch.count == maxInboundBatch {
						flushTUN()
					}
				}
				continue
			}
			if plain := e.acceptInboundDataCached(pkt, srcEp, sourceDirect, types.PublicKey{}, rxCache); plain != nil {
				// The in-place decrypt leaves unused wire-header bytes as
				// headroom, without touching any adjacent datagram.
				end := protocol.DataHeaderSize + len(plain)
				incoming[count] = pkt[:end:end]
				count++
				if count == len(incoming) {
					flushTUN()
				}
			}
			continue
		}
		rxCache.flushKernel(e)
		flushTUN()
		switch pType {
		case protocol.PacketMeshCircuitData, protocol.PacketMeshBound, protocol.PacketMeshFast, protocol.PacketMeshForward:
			item, relayOK, localSrc, localInner, localRet, localOK := e.processInboundMeshFrameCached(
				pkt, pType, srcEp, sourceDirect, connID, lease, &meshCache,
			)
			if localOK {
				meshLocalSrcs[meshLocalCount] = localSrc
				meshLocalInners[meshLocalCount] = localInner
				meshLocalReturns[meshLocalCount] = localRet
				meshLocalCount++
				if meshLocalCount == maxInboundBatch {
					flushMeshLocal()
				}
			} else if relayOK {
				if relayCount > 0 && relayNextPeer != item.nextPeer {
					flushRelay()
				}
				if relayCount == 0 {
					relayNextPeer = item.nextPeer
				}
				relayItems[relayCount] = item
				relayCount++
				if relayCount == maxOutboundBatch {
					flushRelay()
				}
			}
		default:
			flushMeshLocal()
			flushRelay()
			rxCache.flush()
			e.handleIncomingWirePacket(pkt, srcEp, sourceDirect, types.PublicKey{}, connID)
			*rxCache = inboundBatchCache{}
			rxCache.beginKernel(e, lease)
		}
	}
	flushTUN()
	flushMeshLocal()
	flushRelay()
}

// handleCenterRelayedBatch processes a burst of center-relayed frames, coalescing
// verified PacketData into WritePacketBatch / tunWriteLoop just like direct UDP/TCP bursts.
func (e *Engine) handleCenterRelayedBatch(srcs []types.PublicKey, inners [][]byte) {
	lease := e.controlUntil.Load()
	e.deliverRelayedInnerBatch(sourceCenterRelay, srcs, inners, nil, lease)
}

func (e *Engine) flushRelayForwardBatch(items []queuedRelayFrame) {
	if !e.isRunning() {
		return
	}
	var group [maxOutboundBatch][]byte
	var groupIdx [maxOutboundBatch]int
	for i := range items {
		if items[i].wire == nil {
			continue
		}
		ep := items[i].ep
		nextPeer := items[i].nextPeer
		if !e.relayEndpointUsable(nextPeer, ep, items[i].forcedProto) {
			e.retryRelayFrameFallback(&items[i], e.controlUntil.Load())
			items[i].wire = nil
			continue
		}
		connID := items[i].connID
		g := append(group[:0], items[i].wire)
		idx := append(groupIdx[:0], i)
		for j := i + 1; j < len(items); j++ {
			if items[j].wire != nil && items[j].ep == ep && items[j].nextPeer == nextPeer && items[j].connID == connID {
				g = append(g, items[j].wire)
				idx = append(idx, j)
				items[j].wire = nil
			}
		}
		ctx := context.Background()
		var cancel context.CancelFunc
		if ep.Proto != types.ProtoUDP {
			ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		}
		var sent int
		var err error
		if connID != 0 {
			sent, err = e.sendBoundPeerBatch(ctx, ep, connID, nextPeer, g)
		} else {
			sent, err = e.sendSanitizedPeerBatch(ctx, ep, g)
		}
		if cancel != nil {
			cancel()
		}
		if sent > 0 {
			var totalBytes uint64
			for k := range sent {
				totalBytes += uint64(len(g[k]))
			}
			e.peerRelayedFrames.Add(uint64(sent))
			e.peerRelayedBytes.Add(totalBytes)
		}
		if err != nil && sent < len(g) {
			e.recordPeerSendFailure(nextPeer, ep)
			lease := e.controlUntil.Load()
			for k := sent; k < len(g); k++ {
				e.retryRelayFrameFallback(&items[idx[k]], lease)
			}
		}
		clear(g)
		items[i].wire = nil
	}
}

func (e *Engine) retryRelayFrameFallback(item *queuedRelayFrame, lease *time.Time) {
	frame := item.retryFrame
	if !e.isLeaseActive(lease) || len(frame.Inner) == 0 {
		return
	}
	nextPeer, ep, remRoute, forcedProto, ok := e.advanceMeshHop(frame)
	if !ok {
		return
	}
	frame.Route = remRoute
	frame.Return = e.appendMeshReturnTrail(frame.Source, frame.Previous, item.inProto, frame.Return, nextPeer, nil)
	wire, laneEP, connID, circuitExp, err := e.encodeMeshHopCached(nil, nextPeer, ep, frame, lease, true, nil)
	if err != nil || !e.isLeaseActive(lease) {
		return
	}
	if !circuitExp.IsZero() && time.Until(circuitExp) < minCircuitSendMargin {
		wire, laneEP, connID, circuitExp, err = e.encodeMeshHopCached(nil, nextPeer, ep, frame, lease, false, nil)
		if err != nil || !e.isLeaseActive(lease) {
			return
		}
	}
	ctx := context.Background()
	var cancel context.CancelFunc
	circuitBounded := false
	if ep.Proto != types.ProtoUDP {
		timeout := 5 * time.Second
		if !circuitExp.IsZero() {
			rem := time.Until(circuitExp)
			if rem <= 0 {
				return
			}
			if rem < timeout {
				timeout = rem
				circuitBounded = true
			}
		}
		ctx, cancel = context.WithTimeout(ctx, timeout)
	}
	sendOnce := func(sendCtx context.Context, cID uint64, w []byte) (int, error) {
		if cID != 0 {
			return e.sendBoundPeerBatch(sendCtx, laneEP, cID, nextPeer, [][]byte{w})
		}
		return e.sendSanitizedPeerBatchFor(sendCtx, nextPeer, laneEP, [][]byte{w})
	}
	if !e.isLeaseActive(lease) || !e.relayEndpointUsable(nextPeer, ep, forcedProto) {
		if cancel != nil {
			cancel()
		}
		return
	}
	sent, err := sendOnce(ctx, connID, wire)
	if cancel != nil {
		cancel()
	}
	if err != nil && sent == 0 && circuitBounded && errors.Is(err, context.DeadlineExceeded) {
		if !e.isLeaseActive(lease) {
			return
		}
		wire, laneEP, connID, _, err = e.encodeMeshHopCached(nil, nextPeer, ep, frame, lease, false, nil)
		if err != nil || !e.isLeaseActive(lease) || !e.relayEndpointUsable(nextPeer, ep, forcedProto) {
			return
		}
		retryCtx, retryCancel := context.WithTimeout(context.Background(), 5*time.Second)
		sent, err = sendOnce(retryCtx, connID, wire)
		retryCancel()
	}
	if err != nil || sent == 0 {
		if laneEP == ep && !e.hub.HasPeerLane(ep, nextPeer, connID) {
			e.recordPeerSendFailure(nextPeer, ep)
		}
		return
	}
	e.peerRelayedFrames.Add(1)
	e.peerRelayedBytes.Add(uint64(len(wire)))
}

// processInboundMeshFrame checks the incoming hop's circuit or authenticates the wire frame.
// If localPub is the destination it delivers Inner immediately; otherwise it prepares the next-hop wire frame.
func (e *Engine) processInboundMeshFrame(pkt []byte, pType protocol.PacketType, srcEp types.Endpoint, srcMode incomingSource, srcConnID uint64, dst []byte) (queuedRelayFrame, bool) {
	if srcMode != sourceDirect {
		return queuedRelayFrame{}, false
	}
	var frame protocol.MeshForward
	var circuit meshCircuitIn
	var err error
	switch pType {
	case protocol.PacketMeshCircuitData:
		cd, decErr := protocol.DecodeMeshCircuitData(pkt)
		if decErr != nil {
			return queuedRelayFrame{}, false
		}
		var ok bool
		circuit, ok = e.meshCircuits.receive(cd.ID, srcEp, srcConnID, time.Now())
		if !ok || !meshCircuitCarriesData(cd.Inner, circuit.key.route.Source) ||
			!e.verifyMeshCircuitDataFrame(circuit.key.peer, cd) {
			return queuedRelayFrame{}, false
		}
		frame = protocol.MeshForward{
			Previous: circuit.key.peer, Source: circuit.key.route.Source, Target: circuit.key.route.Target,
			TTL: circuit.key.route.TTL, StrictReturn: circuit.key.route.StrictReturn,
			Route: circuit.key.route.SourceRoute(), Return: circuit.key.route.ReturnRoute(), Inner: cd.Inner,
		}
	case protocol.PacketMeshBound:
		boundPeer, ok := e.hub.BoundStreamRxPeer(srcEp, srcConnID)
		if !ok {
			return queuedRelayFrame{}, false
		}
		frame, err = protocol.DecodeMeshBound(pkt, boundPeer)
	case protocol.PacketMeshFast:
		frame, err = protocol.DecodeMeshFastWithVerifier(pkt, e.cryptoMgr.VerifyMeshGMAC)
	case protocol.PacketMeshForward:
		frame, err = protocol.DecodeMeshForwardWithVerifier(pkt, e.cryptoMgr.VerifyMeshHop)
	default:
		return queuedRelayFrame{}, false
	}
	if err != nil || !e.allowPeerTransport(frame.Previous, srcEp, srcMode) {
		return queuedRelayFrame{}, false
	}
	hop := e.getPeerRuntime(frame.Previous)
	if hop == nil || e.getPeerRuntime(frame.Source) == nil {
		return queuedRelayFrame{}, false
	}
	if pType == protocol.PacketMeshForward && !e.cryptoMgr.AcceptMeshHop(frame.Previous, frame.SentAt, frame.Sequence) {
		return queuedRelayFrame{}, false
	}
	if pType != protocol.PacketMeshCircuitData {
		e.onAuthenticatedInboundDirectRx(hop, frame.Previous, srcEp)
	}
	e.recordMeshPayloadHop(frame.Previous, frame.Inner)
	if frame.Target == e.cryptoMgr.LocalPublicKey() {
		ret := meshReturnRoute(frame.Source, frame.Previous, srcEp.Proto, frame.Return, frame.StrictReturn)
		e.handleIncomingWirePacketWithReturn(frame.Inner, types.Endpoint{}, sourcePeerRelay, frame.Source, ret, 0)
		return queuedRelayFrame{}, false
	}
	mode, enabled, limit := e.stateMgr.RelayPolicy()
	if frame.TTL <= 1 || !e.canRelayWithPolicy(mode, enabled) || e.getPeerRuntime(frame.Target) == nil {
		return queuedRelayFrame{}, false
	}
	if !e.allowRelayBandwidth(len(pkt), limit) {
		return queuedRelayFrame{}, false
	}
	frame.TTL--
	retryFrame := frame
	nextPeer, ep, forcedProto := circuit.next, circuit.nextEP, circuit.forcedProto
	if pType == protocol.PacketMeshCircuitData && e.relayEndpointUsable(nextPeer, ep, forcedProto) {
		if e.getPeerRuntime(nextPeer) == nil {
			return queuedRelayFrame{}, false
		}
		frame.Route = circuit.remainingRoute()
		e.recordMeshPayloadHop(nextPeer, frame.Inner)
	} else {
		var remRoute []protocol.MeshRouteHop
		var ok bool
		nextPeer, ep, remRoute, forcedProto, ok = e.advanceMeshHop(retryFrame)
		if !ok {
			return queuedRelayFrame{}, false
		}
		frame.Route = remRoute
	}
	frame.Return = e.appendMeshReturnTrail(frame.Source, frame.Previous, srcEp.Proto, frame.Return, nextPeer, nil)
	wire, connID, err := e.reencodeMeshRelayFrame(pkt, pType, dst, nextPeer, ep, frame)
	if err != nil {
		return queuedRelayFrame{}, false
	}
	return queuedRelayFrame{
		nextPeer: nextPeer, ep: ep, forcedProto: forcedProto, inProto: srcEp.Proto, connID: connID,
		wire: wire, frame: frame, retryFrame: retryFrame,
	}, true
}
