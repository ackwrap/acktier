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
	if !e.isRunning() || ep.Addr == "" {
		return
	}
	salt, ok := e.cryptoMgr.MeshTxSalt(peer)
	if !ok {
		return
	}
	bind := protocol.MeshBind{
		IsAck:    isAck,
		Sender:   e.cryptoMgr.LocalPublicKey(),
		SentAt:   time.Now().UnixNano(),
		Sequence: e.meshSeq.Add(1),
		TxSalt:   salt,
	}
	if _, ekm, ok := e.hub.StreamConnInfo(ep); ok {
		bind.HasEKM = true
		bind.EKMProof = protocol.HashMeshBindEKM(ekm)
	}
	pkt, err := protocol.EncodeMeshBind(bind, peer, e.cryptoMgr.SignMeshHop)
	if err != nil {
		return
	}
	_ = e.sendPeerPacket(context.Background(), ep, pkt)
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
	ok, rotated := e.cryptoMgr.AcceptMeshBind(bind.Sender, bind.SentAt, bind.TxSalt)
	if !ok {
		return
	}
	if rotated {
		// A new peer key generation needs another confirmation of our salt.
		pr.meshFastTxReady.Store(false)
	}
	e.hub.MarkStreamAuthenticated(srcEp, srcConnID)
	e.onAuthenticatedInboundDirectRx(pr, bind.Sender, srcEp)

	if bind.HasEKM {
		if connID, ekm, ok := e.hub.StreamConnInfo(srcEp); ok && connID == srcConnID && bind.EKMProof == protocol.HashMeshBindEKM(ekm) {
			if e.hub.BindStreamRx(srcEp, connID, bind.Sender) && bind.IsAck {
				e.hub.BindStreamTx(srcEp, connID, bind.Sender)
			}
		}
	}
	if bind.IsAck {
		pr.meshFastTxReady.Store(true)
		return
	}
	e.sendMeshBind(bind.Sender, srcEp, true)
	if rotated {
		e.sendMeshBind(bind.Sender, srcEp, false)
	}
}

func (e *Engine) nextHopForMeshFrame(frame protocol.MeshForward) (types.PublicKey, types.Endpoint, bool) {
	if frame.Target != frame.Previous && frame.Target != frame.Source {
		if ep, _, ok := e.selector.BestEndpoint(frame.Target); ok {
			return frame.Target, ep, true
		}
	}
	if rt, ok := e.meshRouter.Lookup(frame.Target); ok && rt.NextHop != frame.Source && rt.NextHop != frame.Previous {
		if ep, _, ok := e.selector.BestEndpoint(rt.NextHop); ok {
			return rt.NextHop, ep, true
		}
	}
	return types.PublicKey{}, types.Endpoint{}, false
}

// encodeMeshHopInto encodes a mesh hop for next over ep using the fastest mutually confirmed wire format:
//   - PacketMeshCircuitData (no per-packet MAC) on an authorized plain UDP/TCP path;
//   - PacketMeshBound (0 MAC, 68B header) when ep is mutually EKM-bound to next on exact boundConnID;
//   - PacketMeshFast (full-frame AES-256-GMAC with a directional key) when next confirmed MeshBind;
//   - PacketMeshForward (legacy full-frame HMAC-SHA256) otherwise.
func (e *Engine) encodeMeshHopInto(dst []byte, next types.PublicKey, ep types.Endpoint, frame protocol.MeshForward) ([]byte, uint64, error) {
	if wire, connID, err := e.encodeMeshCircuit(dst, next, ep, frame); wire != nil || err != nil {
		return wire, connID, err
	}
	if connID, ok := e.hub.BoundStreamTxConnID(ep, next); ok {
		wire, err := protocol.EncodeMeshBoundInto(dst, frame)
		return wire, connID, err
	}
	frame.Previous = e.cryptoMgr.LocalPublicKey()
	frame.SentAt = time.Now().Unix()
	if pr := e.getPeerRuntime(next); pr != nil && pr.meshFastTxReady.Load() {
		if wire, err := e.cryptoMgr.EncodeMeshFast(dst, next, frame, false); wire != nil || err != nil {
			return wire, 0, err
		}
	}
	frame.Sequence = e.meshSeq.Add(1)
	wire, err := protocol.EncodeMeshForwardWithSigner(frame, next, e.cryptoMgr.SignMeshHop)
	return wire, 0, err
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
		inPlace := inType == protocol.PacketMeshFast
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
	rt, ok := e.meshRouter.LookupRelay(dstPeer)
	if !ok {
		return 0, errors.New("no multi-hop peer route available")
	}
	localPub := e.cryptoMgr.LocalPublicKey()
	bufs := relayBatchBufPool.Get().(*[maxOutboundBatch][outboundWireBufSize]byte)
	defer relayBatchBufPool.Put(bufs)

	var batch [maxOutboundBatch][]byte
	totalSent := 0
	for attempts := 0; totalSent < len(innerPkts) && attempts < transport.MaxCandidatesPerPeer; attempts++ {
		if !e.isRunning() {
			return totalSent, errors.New("data plane is not authorized")
		}
		ep, _, ok := e.selector.BestEndpoint(rt.NextHop)
		if !ok {
			return totalSent, errors.New("next-hop direct endpoint unavailable")
		}
		chunk := min(len(innerPkts)-totalSent, maxOutboundBatch)
		count := 0
		var batchConnID uint64
		for i := range chunk {
			frame := protocol.MeshForward{
				TTL:    protocol.DefaultHopTTL,
				Source: localPub,
				Target: dstPeer,
				Inner:  innerPkts[totalSent+i],
			}
			encoded, connID, err := e.encodeMeshHopInto(bufs[i][:], rt.NextHop, ep, frame)
			if err != nil {
				if count == 0 {
					return totalSent, err
				}
				break
			}
			if count == 0 {
				batchConnID = connID
			} else if connID != batchConnID {
				// Do not mix bound and non-bound frames in one batch flush.
				break
			}
			batch[count] = encoded
			count++
		}
		ctx := context.Background()
		var cancel context.CancelFunc
		if ep.Proto != types.ProtoUDP {
			ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		}
		var sent int
		var err error
		if batchConnID != 0 {
			sent, err = e.sendBoundPeerBatch(ctx, ep, batchConnID, rt.NextHop, batch[:count])
		} else {
			sent, err = e.sendSanitizedPeerBatch(ctx, ep, batch[:count])
		}
		if cancel != nil {
			cancel()
		}
		totalSent += sent
		if err != nil {
			e.selector.RecordSendFailure(rt.NextHop, ep)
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
	nextPeer types.PublicKey
	ep       types.Endpoint
	connID   uint64
	wire     []byte
	frame    protocol.MeshForward // Retained for fallback re-encoding if primary next-hop write fails.
}

// OnTransportPacketBatch processes complete frames from one receive endpoint.
// It can coalesce validated local data and batch mesh sends by next hop.
func (e *Engine) OnTransportPacketBatch(pkts [][]byte, srcEp types.Endpoint, connID uint64) {
	lease := e.controlUntil.Load()
	if len(pkts) == 0 || (e.disableUDP && srcEp.Proto.UsesUDP()) || lease == nil || !time.Now().Before(*lease) {
		return
	}
	if len(pkts) == 1 {
		e.handleIncomingWirePacket(pkts[0], srcEp, sourceDirect, types.PublicKey{}, connID)
		return
	}

	var relayOut [maxOutboundBatch]queuedRelayFrame
	var relayBufs *[maxOutboundBatch][outboundWireBufSize]byte
	relayCount := 0
	writer, _ := e.tunDev.(tun.PacketBatchWriter)
	if writer != nil && !tun.AcceptsBorrowedPackets(e.tunDev) {
		writer = nil
	}
	asyncWrite := e.tunWriteCh != nil && writer != nil
	if asyncWrite && len(pkts) >= 16 && len(pkts) <= maxInboundBatch {
		if !e.isRunning() {
			return
		}
		allSmallData := true
		for _, pkt := range pkts {
			if len(pkt) < protocol.HeaderMinSize || len(pkt) > outboundWireBufSize || protocol.PacketType(pkt[2]) != protocol.PacketData {
				allSmallData = false
				break
			}
		}
		if allSmallData {
			rxBatch := tunWriteBatchPool.Get().(*tunWriteBatch)
			var dsts [maxInboundBatch][]byte
			var peers [maxInboundBatch]types.PublicKey
			var plains [maxInboundBatch][]byte
			var errs [maxInboundBatch]error
			for i := range pkts {
				dsts[i] = rxBatch.bufs[i][protocol.DataHeaderSize:protocol.DataHeaderSize]
			}
			e.cryptoMgr.OpenPacketBatchInto(pkts, dsts[:len(pkts)], peers[:len(pkts)], plains[:len(pkts)], errs[:len(pkts)])
			authed := false
			for i := range pkts {
				if plain := e.acceptDecryptedInboundData(peers[i], plains[i], errs[i], srcEp, sourceDirect, types.PublicKey{}); plain != nil {
					authed = true
					end := protocol.DataHeaderSize + len(plain)
					rxBatch.packets[rxBatch.count] = rxBatch.bufs[i][:end:end]
					rxBatch.count++
				}
			}
			if authed && connID != 0 {
				e.hub.MarkStreamAuthenticated(srcEp, connID)
			}
			if rxBatch.count == 0 {
				tunWriteBatchPool.Put(rxBatch)
				return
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
			return
		}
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
		if relayBufs != nil {
			relayBatchBufPool.Put(relayBufs)
		}
	}()

	for _, pkt := range pkts {
		pType, _, _, err := protocol.ParseHeader(pkt)
		if err != nil {
			continue
		}
		if pType == protocol.PacketData && writer != nil {
			if !e.isRunning() {
				return
			}
			if asyncWrite && len(pkt) <= outboundWireBufSize {
				if rxBatch == nil {
					rxBatch = tunWriteBatchPool.Get().(*tunWriteBatch)
				}
				slot := &rxBatch.bufs[rxBatch.count]
				if plain := e.acceptInboundDataInto(slot[protocol.DataHeaderSize:protocol.DataHeaderSize], pkt, srcEp, sourceDirect, types.PublicKey{}); plain != nil {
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
				if plain := e.acceptInboundData(pkt, srcEp, sourceDirect, types.PublicKey{}); plain != nil {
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
			if plain := e.acceptInboundData(pkt, srcEp, sourceDirect, types.PublicKey{}); plain != nil {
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
		flushTUN()
		switch pType {
		case protocol.PacketMeshCircuitData, protocol.PacketMeshBound, protocol.PacketMeshFast, protocol.PacketMeshForward:
			if relayBufs == nil {
				relayBufs = relayBatchBufPool.Get().(*[maxOutboundBatch][outboundWireBufSize]byte)
			}
			if item, ok := e.processInboundMeshFrame(pkt, pType, srcEp, sourceDirect, connID, relayBufs[relayCount][:]); ok {
				relayOut[relayCount] = item
				relayCount++
				if relayCount == maxOutboundBatch {
					e.flushRelayForwardBatch(relayOut[:relayCount])
					relayCount = 0
				}
			}
		default:
			e.handleIncomingWirePacket(pkt, srcEp, sourceDirect, types.PublicKey{}, connID)
		}
	}
	flushTUN()
	if relayCount > 0 {
		e.flushRelayForwardBatch(relayOut[:relayCount])
	}
}

// handleCenterRelayedBatch processes a burst of center-relayed frames, coalescing
// verified PacketData into WritePacketBatch / tunWriteLoop just like direct UDP/TCP bursts.
func (e *Engine) handleCenterRelayedBatch(srcs []types.PublicKey, inners [][]byte) {
	lease := e.controlUntil.Load()
	if len(inners) == 0 || lease == nil || !time.Now().Before(*lease) {
		return
	}
	if len(inners) == 1 {
		e.handleIncomingWirePacket(inners[0], types.Endpoint{}, sourceCenterRelay, srcs[0], 0)
		return
	}
	writer, _ := e.tunDev.(tun.PacketBatchWriter)
	if writer != nil && !tun.AcceptsBorrowedPackets(e.tunDev) {
		writer = nil
	}
	asyncWrite := e.tunWriteCh != nil && writer != nil
	if asyncWrite && len(inners) >= 16 && len(inners) <= maxInboundBatch {
		if !e.isRunning() {
			return
		}
		allSmallData := true
		for _, pkt := range inners {
			if len(pkt) < protocol.HeaderMinSize || len(pkt) > outboundWireBufSize || protocol.PacketType(pkt[2]) != protocol.PacketData {
				allSmallData = false
				break
			}
		}
		if allSmallData {
			rxBatch := tunWriteBatchPool.Get().(*tunWriteBatch)
			var dsts [maxInboundBatch][]byte
			var peers [maxInboundBatch]types.PublicKey
			var plains [maxInboundBatch][]byte
			var errs [maxInboundBatch]error
			for i := range inners {
				dsts[i] = rxBatch.bufs[i][protocol.DataHeaderSize:protocol.DataHeaderSize]
			}
			e.cryptoMgr.OpenPacketBatchInto(inners, dsts[:len(inners)], peers[:len(inners)], plains[:len(inners)], errs[:len(inners)])
			for i := range inners {
				if plain := e.acceptDecryptedInboundData(peers[i], plains[i], errs[i], types.Endpoint{}, sourceCenterRelay, srcs[i]); plain != nil {
					end := protocol.DataHeaderSize + len(plain)
					rxBatch.packets[rxBatch.count] = rxBatch.bufs[i][:end:end]
					rxBatch.count++
				}
			}
			if rxBatch.count == 0 {
				tunWriteBatchPool.Put(rxBatch)
				return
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
			return
		}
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
	}()

	for i, pkt := range inners {
		pType, _, _, err := protocol.ParseHeader(pkt)
		if err != nil {
			continue
		}
		if pType == protocol.PacketData && writer != nil {
			if !e.isRunning() {
				return
			}
			if asyncWrite && len(pkt) <= outboundWireBufSize {
				if rxBatch == nil {
					rxBatch = tunWriteBatchPool.Get().(*tunWriteBatch)
				}
				slot := &rxBatch.bufs[rxBatch.count]
				if plain := e.acceptInboundDataInto(slot[protocol.DataHeaderSize:protocol.DataHeaderSize], pkt, types.Endpoint{}, sourceCenterRelay, srcs[i]); plain != nil {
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
				if plain := e.acceptInboundData(pkt, types.Endpoint{}, sourceCenterRelay, srcs[i]); plain != nil {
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
			if plain := e.acceptInboundData(pkt, types.Endpoint{}, sourceCenterRelay, srcs[i]); plain != nil {
				end := protocol.DataHeaderSize + len(plain)
				incoming[count] = pkt[:end:end]
				count++
				if count == len(incoming) {
					flushTUN()
				}
			}
			continue
		}
		flushTUN()
		e.handleIncomingWirePacket(pkt, types.Endpoint{}, sourceCenterRelay, srcs[i], 0)
	}
	flushTUN()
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
			e.selector.RecordSendFailure(nextPeer, ep)
			for k := sent; k < len(g); k++ {
				e.retryRelayFrameFallback(items[idx[k]].frame)
			}
		}
		clear(g)
		items[i].wire = nil
	}
}

func (e *Engine) retryRelayFrameFallback(frame protocol.MeshForward) {
	if !e.isRunning() || len(frame.Inner) == 0 {
		return
	}
	nextPeer, ep, ok := e.nextHopForMeshFrame(frame)
	if !ok {
		return
	}
	wire, connID, err := e.encodeMeshHopInto(nil, nextPeer, ep, frame)
	if err != nil {
		return
	}
	ctx := context.Background()
	var cancel context.CancelFunc
	if ep.Proto != types.ProtoUDP {
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	if connID != 0 {
		if _, err := e.sendBoundPeerBatch(ctx, ep, connID, nextPeer, [][]byte{wire}); err != nil {
			e.selector.RecordSendFailure(nextPeer, ep)
			return
		}
	} else if err := e.sendPeerPacket(ctx, ep, wire); err != nil {
		e.selector.RecordSendFailure(nextPeer, ep)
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
		id, inner, err := protocol.DecodeMeshCircuitData(pkt)
		if err != nil {
			return queuedRelayFrame{}, false
		}
		var ok bool
		circuit, ok = e.meshCircuits.receive(id, srcEp, srcConnID, time.Now())
		if !ok || !meshCircuitCarriesData(inner, circuit.key.route.Source) {
			return queuedRelayFrame{}, false
		}
		frame = protocol.MeshForward{
			Previous: circuit.key.peer, Source: circuit.key.route.Source, Target: circuit.key.route.Target,
			TTL: circuit.key.route.TTL, Inner: inner,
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
	if err != nil {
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
	if frame.Target == e.cryptoMgr.LocalPublicKey() {
		e.handleIncomingWirePacket(frame.Inner, types.Endpoint{}, sourcePeerRelay, frame.Source, 0)
		return queuedRelayFrame{}, false
	}
	if frame.TTL <= 1 || !e.effectiveCanRelay() || e.getPeerRuntime(frame.Target) == nil {
		return queuedRelayFrame{}, false
	}
	if !e.allowRelayBandwidth(len(pkt)) {
		return queuedRelayFrame{}, false
	}
	frame.TTL--
	nextPeer, ep := circuit.next, circuit.nextEP
	if pType == protocol.PacketMeshCircuitData {
		if e.getPeerRuntime(nextPeer) == nil {
			return queuedRelayFrame{}, false
		}
	} else {
		var ok bool
		nextPeer, ep, ok = e.nextHopForMeshFrame(frame)
		if !ok {
			return queuedRelayFrame{}, false
		}
	}
	wire, connID, err := e.reencodeMeshRelayFrame(pkt, pType, dst, nextPeer, ep, frame)
	if err != nil {
		return queuedRelayFrame{}, false
	}
	return queuedRelayFrame{nextPeer: nextPeer, ep: ep, connID: connID, wire: wire, frame: frame}, true
}
