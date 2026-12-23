package engine

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	relayPerHopFrameLimit       = 512  // Initial ring capacity and cap for pure UDP hops
	relayStreamHopFrameLimit    = 4096 // ~5 MiB BDP buffer for TCP/AnyTLS transit hops (e.g. 1 Gbps hop -> 150 ms WAN hop)
	relayGlobalFrameLimit       = 16384
	relayStreamBackpressureWait = 60 * time.Millisecond
	minCircuitSendMargin        = 50 * time.Millisecond
	// meshRelayHeadroom reserves enough leading space before frame.Inner so
	// PacketMeshCircuitData (36B), PacketMeshBound (68B + source route), and PacketMeshFast
	// (116B + source route + 16B tag) can all be written in place with zero payload copy.
	meshRelayHeadroom       = 256
	meshRelayMaxPooledInner = outboundWireBufSize - meshRelayHeadroom - protocol.ControlAuthTagSize
)

var relayFramePool = sync.Pool{
	New: func() any { return new([outboundWireBufSize]byte) },
}

func (f *queuedRelayFrame) release() {
	if f.poolBuf != nil {
		relayFramePool.Put(f.poolBuf)
		f.poolBuf = nil
	}
	f.wire = nil
	f.frame.Inner = nil
	f.retryFrame.Inner = nil
	f.lease = nil
}

func cloneRelayInnerOwned(inner []byte) ([]byte, *[outboundWireBufSize]byte) {
	if len(inner) <= meshRelayMaxPooledInner {
		pb := relayFramePool.Get().(*[outboundWireBufSize]byte)
		dst := pb[meshRelayHeadroom : meshRelayHeadroom+len(inner) : meshRelayHeadroom+len(inner)]
		copy(dst, inner)
		return dst, pb
	}
	buf := make([]byte, meshRelayHeadroom+len(inner)+protocol.ControlAuthTagSize)
	dst := buf[meshRelayHeadroom : meshRelayHeadroom+len(inner) : meshRelayHeadroom+len(inner)]
	copy(dst, inner)
	return dst, nil
}

func (e *Engine) isLeaseActive(lease *time.Time) bool {
	return lease != nil && e.controlUntil.Load() == lease && time.Now().Before(*lease)
}

// flushQueuedRelayFrames encodes and sends contiguous runs of items sharing the
// same (ep, nextPeer, lease, connID) in strict FIFO order (never reordering
// across endpoint switches), using zero-copy headroom buffers when available and
// re-checking circuit expiry and lease validity before every send and fallback.
func (e *Engine) flushQueuedRelayFrames(items []queuedRelayFrame, scratchBufs *[maxOutboundBatch][outboundWireBufSize]byte) {
	var group [maxOutboundBatch][]byte

	for i := 0; i < len(items); {
		if items[i].frame.Inner == nil {
			i++
			continue
		}
		lease := items[i].lease
		if !e.isLeaseActive(lease) {
			i++
			continue
		}
		ep := items[i].ep
		nextPeer := items[i].nextPeer
		if !e.relayEndpointUsable(nextPeer, ep, items[i].forcedProto) {
			e.retryRelayFrameFallback(&items[i], lease)
			i++
			continue
		}

		var cache meshRelayBatchCache
		g := group[:0]
		var groupConnID uint64
		groupEP := ep
		var minCircuitExp time.Time
		hasCircuit := false
		end := i

		// Only coalesce a contiguous head prefix sharing the same target lane so
		// endpoint/lane switches never reorder frames within a flow.
		for j := i; j < len(items); j++ {
			if items[j].frame.Inner == nil {
				break
			}
			if items[j].ep != ep || items[j].nextPeer != nextPeer || items[j].lease != lease {
				break
			}
			if !e.isLeaseActive(lease) {
				clear(g)
				return
			}
			wire, laneEP, connID, circuitExp, err := e.encodeRelayItemZeroCopy(items[j], scratchBufs[j][:], true, &cache)
			if err != nil {
				if len(g) == 0 {
					end = j + 1
				}
				break
			}
			if len(g) > 0 && (connID != groupConnID || laneEP != groupEP) {
				break
			}
			if len(g) == 0 {
				groupConnID = connID
				groupEP = laneEP
			}
			if !circuitExp.IsZero() {
				if !hasCircuit || circuitExp.Before(minCircuitExp) {
					minCircuitExp = circuitExp
				}
				hasCircuit = true
			}
			g = append(g, wire)
			end = j + 1
		}
		runStart := i
		i = end
		if len(g) == 0 {
			continue
		}
		if !e.isLeaseActive(lease) {
			clear(g)
			return
		}
		reencodeWithoutCircuit := func(startIdx int) bool {
			g = g[:0]
			groupConnID = 0
			groupEP = ep
			hasCircuit = false
			minCircuitExp = time.Time{}
			var freshCache meshRelayBatchCache
			newEnd := startIdx
			for k := startIdx; k < end; k++ {
				if !e.isLeaseActive(lease) {
					clear(g)
					return false
				}
				wire, laneEP, connID, _, encErr := e.encodeRelayItemZeroCopy(items[k], scratchBufs[k][:], false, &freshCache)
				if encErr != nil {
					if len(g) == 0 {
						newEnd = k + 1
					}
					break
				}
				if len(g) > 0 && (connID != groupConnID || laneEP != groupEP) {
					break
				}
				if len(g) == 0 {
					groupConnID = connID
					groupEP = laneEP
				}
				g = append(g, wire)
				newEnd = k + 1
			}
			runStart = startIdx
			i = newEnd
			return len(g) > 0 && e.isLeaseActive(lease)
		}
		if hasCircuit && time.Until(minCircuitExp) < minCircuitSendMargin {
			if !reencodeWithoutCircuit(runStart) {
				clear(g)
				continue
			}
		}

		// Circuit setup or re-encoding can block while probes invalidate a hop.
		reselectIfUnavailable := func() bool {
			if e.relayEndpointUsable(nextPeer, ep, items[runStart].forcedProto) {
				return false
			}
			for k := runStart; k < i; k++ {
				e.retryRelayFrameFallback(&items[k], lease)
			}
			clear(g)
			return true
		}
		if reselectIfUnavailable() {
			continue
		}

		ctx := context.Background()
		var cancel context.CancelFunc
		circuitBounded := false
		if groupEP.Proto != types.ProtoUDP {
			timeout := 5 * time.Second
			if hasCircuit {
				rem := time.Until(minCircuitExp)
				if rem <= 0 {
					clear(g)
					continue
				}
				if rem < timeout {
					timeout = rem
					circuitBounded = true
				}
			}
			ctx, cancel = context.WithTimeout(ctx, timeout)
		}
		var sent int
		var err error
		if groupConnID != 0 {
			sent, err = e.sendBoundPeerBatch(ctx, groupEP, groupConnID, nextPeer, g)
		} else {
			sent, err = e.sendSanitizedPeerBatchFor(ctx, nextPeer, groupEP, g)
		}
		if cancel != nil {
			cancel()
		}
		// If a circuit-bounded context expired before writing any frames (e.g.
		// waiting on TCP writeMu), keep this endpoint healthy and retry once on
		// the same endpoint using GMAC/HMAC/Bound framing under a normal 5s deadline.
		if err != nil && sent == 0 && circuitBounded && errors.Is(err, context.DeadlineExceeded) {
			if !reencodeWithoutCircuit(runStart) {
				clear(g)
				continue
			}
			if reselectIfUnavailable() {
				continue
			}
			retryCtx, retryCancel := context.WithTimeout(context.Background(), 5*time.Second)
			if groupConnID != 0 {
				sent, err = e.sendBoundPeerBatch(retryCtx, groupEP, groupConnID, nextPeer, g)
			} else {
				sent, err = e.sendSanitizedPeerBatchFor(retryCtx, nextPeer, groupEP, g)
			}
			retryCancel()
		}
		if sent > 0 {
			var totalBytes uint64
			for k := range sent {
				totalBytes += uint64(len(g[k]))
			}
			e.peerRelayedFrames.Add(uint64(sent))
			e.peerRelayedBytes.Add(totalBytes)
		}
		if err != nil && sent < len(g) && (groupEP != ep || e.hub.HasPeerLane(ep, nextPeer, groupConnID)) {
			// A secondary lane closed; retry remaining frames across remaining peer lanes
			// before invalidating the primary endpoint.
			remStart := runStart + sent
			if reencodeWithoutCircuit(remStart) {
				if reselectIfUnavailable() {
					continue
				}
				retryCtx, retryCancel := context.WithTimeout(context.Background(), 5*time.Second)
				var rSent int
				if groupConnID != 0 {
					rSent, err = e.sendBoundPeerBatch(retryCtx, groupEP, groupConnID, nextPeer, g)
				} else {
					rSent, err = e.sendSanitizedPeerBatchFor(retryCtx, nextPeer, groupEP, g)
				}
				retryCancel()
				if rSent > 0 {
					var extraBytes uint64
					for k := range rSent {
						extraBytes += uint64(len(g[k]))
					}
					e.peerRelayedFrames.Add(uint64(rSent))
					e.peerRelayedBytes.Add(extraBytes)
				}
				sent = rSent
			}
		}
		if err != nil && sent < len(g) {
			if groupEP == ep && !e.hub.HasPeerLane(ep, nextPeer, groupConnID) {
				e.recordPeerSendFailure(nextPeer, ep)
			}
			for k := sent; k < len(g); k++ {
				if !e.isLeaseActive(lease) {
					clear(g)
					return
				}
				e.retryRelayFrameFallback(&items[runStart+k], lease)
			}
		}
		clear(g)
	}
}

// encodeRelayItemZeroCopy encodes item into its pooled buffer's leading headroom
// with zero payload copy whenever possible, falling back to scratch when needed.
func (e *Engine) encodeRelayItemZeroCopy(
	item queuedRelayFrame, scratch []byte, allowCircuit bool, cache *meshRelayBatchCache,
) ([]byte, types.Endpoint, uint64, time.Time, error) {
	prio, slot := item.priority, item.flowSlot
	if !prio && slot == 0 {
		prio, slot = protocol.ClassifyWireFrame(item.frame.Inner)
	}
	laneConnID, laneAddr, isBound := e.hub.SelectPeerConn(item.ep, item.nextPeer, prio, slot)
	laneEP := item.ep
	if laneAddr != "" {
		laneEP.Addr = laneAddr
	}
	if item.poolBuf == nil {
		return e.encodeMeshHopLaneCached(scratch, item.nextPeer, laneEP, laneConnID, isBound, item.frame, item.lease, allowCircuit, cache)
	}
	pb := item.poolBuf
	if allowCircuit {
		dst := pb[meshRelayHeadroom-protocol.MeshCircuitHeaderSize:]
		if wire, connID, exp, err := e.encodeMeshCircuitOnConnCached(dst, item.nextPeer, laneEP, laneConnID, item.frame, item.lease, cache); wire != nil || err != nil {
			return wire, laneEP, connID, exp, err
		}
	}
	if item.lease != nil && !e.isLeaseActive(item.lease) {
		return nil, laneEP, 0, time.Time{}, context.Canceled
	}
	routeLen, err := protocol.MeshSourceRouteWireSize(item.frame.Route, item.frame.Target)
	if err != nil {
		return nil, laneEP, 0, time.Time{}, err
	}
	retLen, err := protocol.MeshSourceRouteWireSize(item.frame.Return, item.frame.Source)
	if err != nil {
		return nil, laneEP, 0, time.Time{}, err
	}
	extLen := routeLen + retLen
	if isBound && laneConnID != 0 {
		boundHdr := protocol.MeshBoundHeaderSize + extLen
		dst := scratch
		if boundHdr <= meshRelayHeadroom {
			dst = pb[meshRelayHeadroom-boundHdr:]
		}
		wire, encErr := protocol.EncodeMeshBoundInto(dst, item.frame)
		return wire, laneEP, laneConnID, time.Time{}, encErr
	}
	enc := item.frame
	enc.Previous = e.cryptoMgr.LocalPublicKey()
	if cache != nil {
		enc.SentAt = cache.timestamp().Unix()
	} else {
		enc.SentAt = time.Now().Unix()
	}
	var pr *peerRuntime
	if cache != nil {
		pr = cache.peer(e, item.nextPeer)
	} else {
		pr = e.getPeerRuntime(item.nextPeer)
	}
	if pr != nil && pr.meshFastTxReady.Load() {
		fastHdr := 116 + extLen
		dst := scratch
		if fastHdr <= meshRelayHeadroom {
			dst = pb[meshRelayHeadroom-fastHdr:]
		}
		if wire, encErr := e.cryptoMgr.EncodeMeshFast(dst, item.nextPeer, enc, false); wire != nil || encErr != nil {
			return wire, laneEP, 0, time.Time{}, encErr
		}
	}
	enc.Sequence = e.meshSeq.Add(1)
	wire, err := protocol.EncodeMeshForwardWithSigner(enc, item.nextPeer, e.cryptoMgr.SignMeshHop)
	return wire, laneEP, 0, time.Time{}, err
}

// meshRelayBatchCache lives on the stack for a single batch call and eliminates
// redundant per-packet RWMutex locks, time.Now calls, and ConfigState deep
// copies across a burst of relayed frames.
type meshRelayBatchCache struct {
	authPeer     types.PublicKey
	authConn     uint64
	now          time.Time
	hasPolicy    bool
	canRelay     bool
	maxRelayMbps float64
	peers        [4]struct {
		key types.PublicKey
		pr  *peerRuntime
	}
	peerCount     int
	hasInCircuit  bool
	inCircuitID   protocol.MeshCircuitID
	inCircuitEp   types.Endpoint
	inCircuitConn uint64
	inCircuit     meshCircuitIn
	hasOutCircuit bool
	outCircuitKey meshCircuitKey
	outCircuitID  protocol.MeshCircuitID
	outCircuitExp time.Time
}

func (c *meshRelayBatchCache) timestamp() time.Time {
	if c.now.IsZero() {
		c.now = time.Now()
	}
	return c.now
}

func (c *meshRelayBatchCache) peer(e *Engine, key types.PublicKey) *peerRuntime {
	for i := range c.peerCount {
		if c.peers[i].key == key {
			return c.peers[i].pr
		}
	}
	pr := e.getPeerRuntime(key)
	if pr != nil && c.peerCount < len(c.peers) {
		c.peers[c.peerCount].key = key
		c.peers[c.peerCount].pr = pr
		c.peerCount++
	}
	return pr
}

func (c *meshRelayBatchCache) relayPolicy(e *Engine) (canRelay bool, maxMbps float64) {
	if !c.hasPolicy {
		mode, enabled, limit := e.stateMgr.RelayPolicy()
		c.maxRelayMbps = limit
		c.canRelay = e.canRelayWithPolicy(mode, enabled)
		c.hasPolicy = true
	}
	return c.canRelay, c.maxRelayMbps
}

func (c *meshRelayBatchCache) receiveCircuit(e *Engine, id protocol.MeshCircuitID, srcEp types.Endpoint, srcConnID uint64) (meshCircuitIn, bool) {
	now := c.timestamp()
	ep := srcEp
	ep.IsLAN = false
	if c.hasInCircuit && c.inCircuitID == id && c.inCircuitEp == ep && c.inCircuitConn == srcConnID && now.Before(c.inCircuit.expires) {
		return c.inCircuit, true
	}
	circuit, ok := e.meshCircuits.receive(id, srcEp, srcConnID, now)
	if ok {
		c.hasInCircuit = true
		c.inCircuitID = id
		c.inCircuitEp = ep
		c.inCircuitConn = srcConnID
		c.inCircuit = circuit
	}
	return circuit, ok
}

func (c *meshRelayBatchCache) outgoingCircuit(e *Engine, key meshCircuitKey) (protocol.MeshCircuitID, time.Time, [16]byte) {
	now := c.timestamp()
	if c.hasOutCircuit && c.outCircuitKey == key && c.outCircuitExp.Sub(now) > meshCircuitRenewBefore {
		return c.outCircuitID, c.outCircuitExp, [16]byte{}
	}
	id, exp, nonce := e.meshCircuits.outgoingWithExpiry(key, now)
	if id != (protocol.MeshCircuitID{}) && nonce == ([16]byte{}) && exp.Sub(now) > meshCircuitRenewBefore {
		c.hasOutCircuit = true
		c.outCircuitKey = key
		c.outCircuitID = id
		c.outCircuitExp = exp
	}
	return id, exp, nonce
}

func (e *Engine) encodeMeshCircuitCached(
	dst []byte, next types.PublicKey, ep types.Endpoint, frame protocol.MeshForward,
	lease *time.Time, cache *meshRelayBatchCache,
) ([]byte, uint64, time.Time, error) {
	return e.encodeMeshCircuitOnConnCached(dst, next, ep, 0, frame, lease, cache)
}

func (e *Engine) encodeMeshCircuitOnConnCached(
	dst []byte, next types.PublicKey, ep types.Endpoint, connID uint64, frame protocol.MeshForward,
	lease *time.Time, cache *meshRelayBatchCache,
) ([]byte, uint64, time.Time, error) {
	if !isPlainMeshTransport(ep.Proto) || !meshCircuitCarriesData(frame.Inner, frame.Source) {
		return nil, 0, time.Time{}, nil
	}
	var pr *peerRuntime
	if cache != nil {
		pr = cache.peer(e, next)
	} else {
		pr = e.getPeerRuntime(next)
	}
	if pr == nil {
		return nil, 0, time.Time{}, nil
	}
	if ep.Proto == types.ProtoTCP {
		if connID == 0 {
			connID = e.hub.TCPConnectionID(ep)
		}
		if connID == 0 {
			return nil, 0, time.Time{}, nil
		}
	} else {
		connID = 0
	}
	ep.IsLAN = false
	circuitRoute := protocol.NewMeshCircuitRoute(frame.Source, frame.Target, frame.TTL, frame.Route, frame.Return...)
	circuitRoute.StrictReturn = frame.StrictReturn
	key := meshCircuitKey{
		peer: next, ep: ep, connID: connID,
		route: circuitRoute,
	}
	var (
		id    protocol.MeshCircuitID
		exp   time.Time
		nonce [16]byte
		now   time.Time
	)
	if cache != nil {
		now = cache.timestamp()
		id, exp, nonce = cache.outgoingCircuit(e, key)
	} else {
		now = time.Now()
		id, exp, nonce = e.meshCircuits.outgoingWithExpiry(key, now)
	}
	if nonce != ([16]byte{}) {
		e.sendMeshCircuitSetup(key, protocol.MeshCircuitSetup{
			MeshCircuitRoute: key.route, Sender: e.cryptoMgr.LocalPublicKey(), SentAt: now.UnixNano(), Nonce: nonce,
			ID: id,
		})
		now = time.Now()
		if cache != nil {
			cache.now = now
			cache.hasOutCircuit = false
		}
		if lease != nil && !e.isLeaseActive(lease) {
			return nil, 0, time.Time{}, context.Canceled
		}
		id, exp = e.meshCircuits.validOutgoing(key, now)
	}
	if id == (protocol.MeshCircuitID{}) || !now.Before(exp) {
		return nil, 0, time.Time{}, nil
	}
	wire, err := e.encodeMeshCircuitDataFrame(dst, next, id, now.Unix(), frame.Inner, pr)
	return wire, connID, exp, err
}

// encodeMeshHopCached encodes a copy of frame into caller-owned dst at send time
// without ever mutating the caller's original frame.Previous.
func (e *Engine) encodeMeshHopCached(
	dst []byte, next types.PublicKey, ep types.Endpoint, frame protocol.MeshForward,
	lease *time.Time, allowCircuit bool, cache *meshRelayBatchCache,
) ([]byte, types.Endpoint, uint64, time.Time, error) {
	prio, slot := protocol.ClassifyWireFrame(frame.Inner)
	laneConnID, laneAddr, isBound := e.hub.SelectPeerConn(ep, next, prio, slot)
	laneEP := ep
	if laneAddr != "" {
		laneEP.Addr = laneAddr
	}
	return e.encodeMeshHopLaneCached(dst, next, laneEP, laneConnID, isBound, frame, lease, allowCircuit, cache)
}

func (e *Engine) encodeMeshHopLaneCached(
	dst []byte, next types.PublicKey, laneEP types.Endpoint, laneConnID uint64, isBound bool, frame protocol.MeshForward,
	lease *time.Time, allowCircuit bool, cache *meshRelayBatchCache,
) ([]byte, types.Endpoint, uint64, time.Time, error) {
	if allowCircuit {
		if wire, connID, exp, err := e.encodeMeshCircuitOnConnCached(dst, next, laneEP, laneConnID, frame, lease, cache); wire != nil || err != nil {
			return wire, laneEP, connID, exp, err
		}
	}
	if lease != nil && !e.isLeaseActive(lease) {
		return nil, laneEP, 0, time.Time{}, context.Canceled
	}
	if isBound && laneConnID != 0 {
		wire, err := protocol.EncodeMeshBoundInto(dst, frame)
		return wire, laneEP, laneConnID, time.Time{}, err
	}
	frame.Previous = e.cryptoMgr.LocalPublicKey()
	if cache != nil {
		frame.SentAt = cache.timestamp().Unix()
	} else {
		frame.SentAt = time.Now().Unix()
	}
	var pr *peerRuntime
	if cache != nil {
		pr = cache.peer(e, next)
	} else {
		pr = e.getPeerRuntime(next)
	}
	if pr != nil && pr.meshFastTxReady.Load() {
		if wire, err := e.cryptoMgr.EncodeMeshFast(dst, next, frame, false); wire != nil || err != nil {
			return wire, laneEP, 0, time.Time{}, err
		}
	}
	frame.Sequence = e.meshSeq.Add(1)
	wire, err := protocol.EncodeMeshForwardWithSigner(frame, next, e.cryptoMgr.SignMeshHop)
	return wire, laneEP, 0, time.Time{}, err
}

// processInboundMeshFrameCached authenticates an inbound mesh frame using per-batch
// lookup caching. If localPub is the final destination it returns (localSrc, localInner, true)
// so the caller can batch-decrypt and batch-write to TUN; if this node is a transit hop
// it copies Inner once into a pooled headroom buffer (preserving original frame.Previous)
// and defers circuit selection and zero-copy header encoding to dequeue/send time.
func (e *Engine) appendMeshReturnTrail(
	source, prev types.PublicKey, inProto types.TransportProto,
	existing []protocol.MeshRouteHop, nextPeer types.PublicKey, cache *meshRelayBatchCache,
) []protocol.MeshRouteHop {
	if inProto == "" || len(existing) >= protocol.MaxSourceRouteHops-1 {
		return nil
	}
	var nextPR *peerRuntime
	if cache != nil {
		nextPR = cache.peer(e, nextPeer)
	} else {
		nextPR = e.getPeerRuntime(nextPeer)
	}
	if nextPR == nil {
		return nil
	}
	nextPR.mu.RLock()
	supported := nextPR.meta.MeshSourceRoute
	nextPR.mu.RUnlock()
	if !supported {
		return nil
	}
	peer := prev
	if peer == source {
		peer = types.PublicKey{}
	} else {
		for _, h := range existing {
			if h.Peer == peer {
				return nil
			}
		}
	}
	out := make([]protocol.MeshRouteHop, 0, len(existing)+1)
	out = append(out, protocol.MeshRouteHop{Peer: peer, Proto: inProto})
	out = append(out, existing...)
	return out
}

func (e *Engine) processInboundMeshFrameCached(
	pkt []byte, pType protocol.PacketType, srcEp types.Endpoint, srcMode incomingSource, srcConnID uint64,
	lease *time.Time, cache *meshRelayBatchCache,
) (item queuedRelayFrame, relayOK bool, localSrc types.PublicKey, localInner []byte, localRet returnRoute, localOK bool) {
	if srcMode != sourceDirect {
		return
	}
	var frame protocol.MeshForward
	var circuit meshCircuitIn
	var err error
	switch pType {
	case protocol.PacketMeshCircuitData:
		cd, decErr := protocol.DecodeMeshCircuitData(pkt)
		if decErr != nil {
			return
		}
		var ok bool
		if cache != nil {
			circuit, ok = cache.receiveCircuit(e, cd.ID, srcEp, srcConnID)
		} else {
			circuit, ok = e.meshCircuits.receive(cd.ID, srcEp, srcConnID, time.Now())
		}
		if !ok || !meshCircuitCarriesData(cd.Inner, circuit.key.route.Source) ||
			!e.verifyMeshCircuitDataFrame(circuit.key.peer, cd) {
			return
		}
		frame = protocol.MeshForward{
			Previous: circuit.key.peer, Source: circuit.key.route.Source, Target: circuit.key.route.Target,
			TTL: circuit.key.route.TTL, StrictReturn: circuit.key.route.StrictReturn,
			Route: circuit.key.route.SourceRoute(), Return: circuit.key.route.ReturnRoute(), Inner: cd.Inner,
		}
	case protocol.PacketMeshBound:
		boundPeer, ok := e.hub.BoundStreamRxPeer(srcEp, srcConnID)
		if !ok {
			return
		}
		frame, err = protocol.DecodeMeshBound(pkt, boundPeer)
	case protocol.PacketMeshFast:
		frame, err = protocol.DecodeMeshFastWithVerifier(pkt, e.cryptoMgr.VerifyMeshGMAC)
	case protocol.PacketMeshForward:
		frame, err = protocol.DecodeMeshForwardWithVerifier(pkt, e.cryptoMgr.VerifyMeshHop)
	default:
		return
	}
	if err != nil || !e.allowPeerTransport(frame.Previous, srcEp, srcMode) {
		return
	}
	var hop, srcPR *peerRuntime
	if cache != nil {
		hop = cache.peer(e, frame.Previous)
		srcPR = cache.peer(e, frame.Source)
	} else {
		hop = e.getPeerRuntime(frame.Previous)
		srcPR = e.getPeerRuntime(frame.Source)
	}
	if hop == nil || srcPR == nil {
		return
	}
	if pType == protocol.PacketMeshForward && !e.cryptoMgr.AcceptMeshHop(frame.Previous, frame.SentAt, frame.Sequence) {
		return
	}
	if srcConnID != 0 && (cache == nil || cache.authConn != srcConnID || cache.authPeer != frame.Previous) {
		e.authenticateInboundStream(srcEp, srcConnID, frame.Previous)
		if cache != nil {
			cache.authConn = srcConnID
			cache.authPeer = frame.Previous
		}
	}
	if pType != protocol.PacketMeshCircuitData {
		e.onAuthenticatedInboundDirectRx(hop, frame.Previous, srcEp)
	}
	e.recordMeshPayloadHop(frame.Previous, frame.Inner)
	if frame.Target == e.cryptoMgr.LocalPublicKey() {
		ret := meshReturnRoute(frame.Source, frame.Previous, srcEp.Proto, frame.Return, frame.StrictReturn)
		return queuedRelayFrame{}, false, frame.Source, frame.Inner, ret, true
	}
	if frame.TTL <= 1 {
		return
	}
	var canRelay bool
	var maxMbps float64
	if cache != nil {
		canRelay, maxMbps = cache.relayPolicy(e)
	} else {
		mode, enabled, limit := e.stateMgr.RelayPolicy()
		canRelay = e.canRelayWithPolicy(mode, enabled)
		maxMbps = limit
	}
	if !canRelay {
		return
	}
	var targetPR *peerRuntime
	if cache != nil {
		targetPR = cache.peer(e, frame.Target)
	} else {
		targetPR = e.getPeerRuntime(frame.Target)
	}
	if targetPR == nil {
		return
	}
	if maxMbps > 0 && !e.allowRelayBandwidth(len(pkt), maxMbps) {
		return
	}
	frame.TTL--
	retryFrame := frame
	nextPeer, ep, forcedProto := circuit.next, circuit.nextEP, circuit.forcedProto
	if pType == protocol.PacketMeshCircuitData && e.relayEndpointUsable(nextPeer, ep, forcedProto) {
		var nextPR *peerRuntime
		if cache != nil {
			nextPR = cache.peer(e, nextPeer)
		} else {
			nextPR = e.getPeerRuntime(nextPeer)
		}
		if nextPR == nil {
			return
		}
		frame.Route = circuit.remainingRoute()
		e.recordMeshPayloadHop(nextPeer, frame.Inner)
	} else {
		var remRoute []protocol.MeshRouteHop
		var ok bool
		nextPeer, ep, remRoute, forcedProto, ok = e.advanceMeshHop(retryFrame)
		if !ok {
			return
		}
		frame.Route = remRoute
	}
	ownedInner, pb := cloneRelayInnerOwned(frame.Inner)
	frame.Return = e.appendMeshReturnTrail(frame.Source, frame.Previous, srcEp.Proto, frame.Return, nextPeer, cache)
	frame.Inner = ownedInner
	retryFrame.Inner = ownedInner
	return queuedRelayFrame{
		nextPeer:    nextPeer,
		ep:          ep,
		forcedProto: forcedProto,
		inProto:     srcEp.Proto,
		frame:       frame,
		retryFrame:  retryFrame,
		poolBuf:     pb,
		lease:       lease,
	}, true, types.PublicKey{}, nil, returnRoute{}, false
}
