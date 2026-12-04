package engine

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	relayPerHopFrameLimit  = 512 // Power of 2; absorbs 64x deeper UDP single-packet bursts than batch slots
	relayGlobalFrameLimit  = 4096
	relayWorkerIdleTimeout = 30 * time.Second
	minCircuitSendMargin   = 50 * time.Millisecond
	// meshRelayHeadroom reserves enough leading space before frame.Inner so
	// PacketMeshCircuitData (20B), PacketMeshBound (68B), and PacketMeshFast
	// (116B + 16B tag) can all be written in place with zero payload copy.
	meshRelayHeadroom       = 128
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

type relayHopQueue struct {
	ring     [relayPerHopFrameLimit]queuedRelayFrame
	head     int
	tail     int
	count    int
	notifyCh chan struct{}
	stopCh   chan struct{}
}

// meshRelayQueues isolates async transit forwarding per next-hop peer using a
// frame-counted ring queue (512 frames/hop, 4096 frames global). Single-packet
// UDP bursts coalesce automatically into up-to-64-frame SendBatch calls on egress.
type meshRelayQueues struct {
	mu     sync.Mutex
	closed bool
	hops   map[types.PublicKey]*relayHopQueue
	queued atomic.Int64
	wg     sync.WaitGroup
}

func (m *meshRelayQueues) enqueueFrames(e *Engine, nextPeer types.PublicKey, items []queuedRelayFrame) {
	if len(items) == 0 {
		return
	}
	select {
	case <-e.closedCh:
		for i := range items {
			items[i].release()
		}
		return
	default:
	}

	// Perform global frame budget check, hop lookup/creation, and ring append
	// under the same mutex as worker exit / removePeer / reset / close so a frame
	// can never enter an already-drained hop ring and leak m.queued.
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		for i := range items {
			items[i].release()
		}
		return
	}
	globalAvail := int(relayGlobalFrameLimit - m.queued.Load())
	if globalAvail <= 0 {
		m.mu.Unlock()
		for i := range items {
			items[i].release()
		}
		return
	}
	if m.hops == nil {
		m.hops = make(map[types.PublicKey]*relayHopQueue)
	}
	hop := m.hops[nextPeer]
	if hop == nil {
		hop = &relayHopQueue{
			notifyCh: make(chan struct{}, 1),
			stopCh:   make(chan struct{}),
		}
		m.hops[nextPeer] = hop
		m.wg.Add(1)
		go m.runHopWorker(e, nextPeer, hop)
	}
	hopAvail := relayPerHopFrameLimit - hop.count
	accept := min(len(items), min(hopAvail, globalAvail))
	for i := range accept {
		hop.ring[hop.tail] = items[i]
		hop.tail = (hop.tail + 1) & (relayPerHopFrameLimit - 1)
	}
	if accept > 0 {
		hop.count += accept
		m.queued.Add(int64(accept))
		select {
		case hop.notifyCh <- struct{}{}:
		default:
		}
	}
	m.mu.Unlock()

	for i := accept; i < len(items); i++ {
		items[i].release()
	}
}

func (m *meshRelayQueues) drainHop(hop *relayHopQueue) {
	var dropped []queuedRelayFrame
	m.mu.Lock()
	if hop.count > 0 {
		dropped = make([]queuedRelayFrame, hop.count)
		for i := range dropped {
			dropped[i] = hop.ring[hop.head]
			hop.ring[hop.head] = queuedRelayFrame{}
			hop.head = (hop.head + 1) & (relayPerHopFrameLimit - 1)
		}
		m.queued.Add(-int64(len(dropped)))
		hop.count = 0
	}
	m.mu.Unlock()
	for i := range dropped {
		dropped[i].release()
	}
}

func (m *meshRelayQueues) runHopWorker(e *Engine, nextPeer types.PublicKey, hop *relayHopQueue) {
	defer m.wg.Done()
	defer m.drainHop(hop)

	var batch [maxOutboundBatch]queuedRelayFrame
	var scratchBufs [maxOutboundBatch][outboundWireBufSize]byte
	idle := time.NewTimer(relayWorkerIdleTimeout)
	defer idle.Stop()

	for {
		// Drain up to 64 ready frames in one lock to maximize UDP GSO/USO and
		// TCP WriteFrames coalescing even when upstream arrives 1 packet at a time.
		// Check retirement under the same lock so a removed/closed hop never sends
		// backlog frames after revocation or reset.
		m.mu.Lock()
		if m.closed || m.hops[nextPeer] != hop {
			m.mu.Unlock()
			return
		}
		n := min(hop.count, maxOutboundBatch)
		for i := range n {
			batch[i] = hop.ring[hop.head]
			hop.ring[hop.head] = queuedRelayFrame{}
			hop.head = (hop.head + 1) & (relayPerHopFrameLimit - 1)
		}
		if n > 0 {
			hop.count -= n
			m.queued.Add(-int64(n))
		}
		m.mu.Unlock()

		if n > 0 {
			e.flushQueuedRelayFrames(batch[:n], &scratchBufs)
			for i := range n {
				batch[i].release()
			}
			if !idle.Stop() {
				select {
				case <-idle.C:
				default:
				}
			}
			idle.Reset(relayWorkerIdleTimeout)
			continue
		}

		select {
		case <-hop.stopCh:
			return
		case <-e.closedCh:
			// Atomically mark closed and detach hop under m.mu before defer drainHop
			// runs so no concurrent enqueue can push into a drained ring.
			m.mu.Lock()
			m.closed = true
			if m.hops[nextPeer] == hop {
				delete(m.hops, nextPeer)
			}
			m.mu.Unlock()
			return
		case <-idle.C:
			m.mu.Lock()
			if hop.count == 0 && m.hops[nextPeer] == hop {
				delete(m.hops, nextPeer)
				close(hop.stopCh)
				m.mu.Unlock()
				return
			}
			m.mu.Unlock()
			idle.Reset(relayWorkerIdleTimeout)
		case <-hop.notifyCh:
		}
	}
}

func (m *meshRelayQueues) removePeer(peer types.PublicKey) {
	m.mu.Lock()
	if hop, ok := m.hops[peer]; ok {
		delete(m.hops, peer)
		close(hop.stopCh)
	}
	m.mu.Unlock()
}

func (m *meshRelayQueues) reset() {
	m.mu.Lock()
	for peer, hop := range m.hops {
		delete(m.hops, peer)
		close(hop.stopCh)
	}
	m.mu.Unlock()
}

func (m *meshRelayQueues) close() {
	m.mu.Lock()
	m.closed = true
	for peer, hop := range m.hops {
		delete(m.hops, peer)
		close(hop.stopCh)
	}
	m.mu.Unlock()
	m.wg.Wait()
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
		if !e.allowPeerTransport(nextPeer, ep, sourceDirect) {
			e.retryRelayFrameFallback(items[i].frame, lease)
			i++
			continue
		}

		var cache meshRelayBatchCache
		g := group[:0]
		var groupConnID uint64
		var minCircuitExp time.Time
		hasCircuit := false
		end := i

		// Only coalesce a contiguous head prefix so endpoint switches (A -> B -> A)
		// never reorder frames across paths.
		for j := i; j < len(items); j++ {
			if items[j].frame.Inner == nil {
				if len(g) == 0 {
					end = j + 1
					continue
				}
				break
			}
			if items[j].ep != ep || items[j].nextPeer != nextPeer || items[j].lease != lease {
				break
			}
			if !e.isLeaseActive(lease) {
				clear(g)
				return
			}
			wire, connID, circuitExp, err := e.encodeRelayItemZeroCopy(items[j], scratchBufs[j][:], true, &cache)
			if err != nil {
				end = j + 1
				if len(g) == 0 {
					continue
				}
				break
			}
			if len(g) > 0 && connID != groupConnID {
				break
			}
			if len(g) == 0 {
				groupConnID = connID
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
		reencodeWithoutCircuit := func() bool {
			g = g[:0]
			groupConnID = 0
			hasCircuit = false
			minCircuitExp = time.Time{}
			var freshCache meshRelayBatchCache
			newEnd := runStart
			for k := runStart; k < end; k++ {
				if !e.isLeaseActive(lease) {
					clear(g)
					return false
				}
				wire, connID, _, encErr := e.encodeRelayItemZeroCopy(items[k], scratchBufs[k][:], false, &freshCache)
				if encErr != nil {
					newEnd = k + 1
					if len(g) == 0 {
						continue
					}
					break
				}
				if len(g) > 0 && connID != groupConnID {
					break
				}
				if len(g) == 0 {
					groupConnID = connID
				}
				g = append(g, wire)
				newEnd = k + 1
			}
			i = newEnd
			return len(g) > 0 && e.isLeaseActive(lease)
		}
		if hasCircuit && time.Until(minCircuitExp) < minCircuitSendMargin {
			if !reencodeWithoutCircuit() {
				clear(g)
				continue
			}
		}

		ctx := context.Background()
		var cancel context.CancelFunc
		circuitBounded := false
		if ep.Proto != types.ProtoUDP {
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
			sent, err = e.sendBoundPeerBatch(ctx, ep, groupConnID, nextPeer, g)
		} else {
			sent, err = e.sendSanitizedPeerBatch(ctx, ep, g)
		}
		if cancel != nil {
			cancel()
		}
		// If a circuit-bounded context expired before writing any frames (e.g.
		// waiting on TCP writeMu), keep this endpoint healthy and retry once on
		// the same endpoint using GMAC/HMAC/Bound framing under a normal 5s deadline.
		if err != nil && sent == 0 && circuitBounded && errors.Is(err, context.DeadlineExceeded) {
			if !reencodeWithoutCircuit() {
				clear(g)
				continue
			}
			retryCtx, retryCancel := context.WithTimeout(context.Background(), 5*time.Second)
			if groupConnID != 0 {
				sent, err = e.sendBoundPeerBatch(retryCtx, ep, groupConnID, nextPeer, g)
			} else {
				sent, err = e.sendSanitizedPeerBatch(retryCtx, ep, g)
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
		if err != nil && sent < len(g) {
			e.selector.RecordSendFailure(nextPeer, ep)
			for k := sent; k < len(g); k++ {
				if !e.isLeaseActive(lease) {
					clear(g)
					return
				}
				e.retryRelayFrameFallback(items[runStart+k].frame, lease)
			}
		}
		clear(g)
	}
}

// encodeRelayItemZeroCopy encodes item into its pooled buffer's leading headroom
// with zero payload copy whenever possible, falling back to scratch when needed.
func (e *Engine) encodeRelayItemZeroCopy(
	item queuedRelayFrame, scratch []byte, allowCircuit bool, cache *meshRelayBatchCache,
) ([]byte, uint64, time.Time, error) {
	if item.poolBuf == nil {
		return e.encodeMeshHopCached(scratch, item.nextPeer, item.ep, item.frame, item.lease, allowCircuit, cache)
	}
	pb := item.poolBuf
	if allowCircuit {
		dst := pb[meshRelayHeadroom-protocol.MeshCircuitHeaderSize:]
		if wire, connID, exp, err := e.encodeMeshCircuitCached(dst, item.nextPeer, item.ep, item.frame, item.lease, cache); wire != nil || err != nil {
			return wire, connID, exp, err
		}
	}
	if item.lease != nil && !e.isLeaseActive(item.lease) {
		return nil, 0, time.Time{}, context.Canceled
	}
	if connID, ok := e.hub.BoundStreamTxConnID(item.ep, item.nextPeer); ok {
		dst := pb[meshRelayHeadroom-protocol.MeshBoundHeaderSize:]
		wire, err := protocol.EncodeMeshBoundInto(dst, item.frame)
		return wire, connID, time.Time{}, err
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
		// PacketMeshFast header is 116 bytes; 128B headroom fits it right before Inner.
		dst := pb[meshRelayHeadroom-116:]
		if wire, err := e.cryptoMgr.EncodeMeshFast(dst, item.nextPeer, enc, false); wire != nil || err != nil {
			return wire, 0, time.Time{}, err
		}
	}
	enc.Sequence = e.meshSeq.Add(1)
	wire, err := protocol.EncodeMeshForwardWithSigner(enc, item.nextPeer, e.cryptoMgr.SignMeshHop)
	return wire, 0, time.Time{}, err
}

// meshRelayBatchCache lives on the stack for a single batch call and eliminates
// redundant per-packet RWMutex locks, time.Now calls, and ConfigState deep
// copies across a burst of relayed frames.
type meshRelayBatchCache struct {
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
		st := e.stateMgr.Get()
		c.maxRelayMbps = st.MaxRelayMbps
		c.canRelay = e.effectiveCanRelay()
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
	connID := e.hub.TCPConnectionID(ep)
	if ep.Proto == types.ProtoTCP && connID == 0 {
		return nil, 0, time.Time{}, nil
	}
	ep.IsLAN = false
	key := meshCircuitKey{
		peer: next, ep: ep, connID: connID,
		route: protocol.MeshCircuitRoute{Source: frame.Source, Target: frame.Target, TTL: frame.TTL},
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
) ([]byte, uint64, time.Time, error) {
	if allowCircuit {
		if wire, connID, exp, err := e.encodeMeshCircuitCached(dst, next, ep, frame, lease, cache); wire != nil || err != nil {
			return wire, connID, exp, err
		}
	}
	if lease != nil && !e.isLeaseActive(lease) {
		return nil, 0, time.Time{}, context.Canceled
	}
	if connID, ok := e.hub.BoundStreamTxConnID(ep, next); ok {
		wire, err := protocol.EncodeMeshBoundInto(dst, frame)
		return wire, connID, time.Time{}, err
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
			return wire, 0, time.Time{}, err
		}
	}
	frame.Sequence = e.meshSeq.Add(1)
	wire, err := protocol.EncodeMeshForwardWithSigner(frame, next, e.cryptoMgr.SignMeshHop)
	return wire, 0, time.Time{}, err
}

// processInboundMeshFrameCached authenticates an inbound mesh frame using per-batch
// lookup caching. If localPub is the final destination it returns (localSrc, localInner, true)
// so the caller can batch-decrypt and batch-write to TUN; if this node is a transit hop
// it copies Inner once into a pooled headroom buffer (preserving original frame.Previous)
// and defers circuit selection and zero-copy header encoding to dequeue/send time.
func (e *Engine) processInboundMeshFrameCached(
	pkt []byte, pType protocol.PacketType, srcEp types.Endpoint, srcMode incomingSource, srcConnID uint64,
	lease *time.Time, cache *meshRelayBatchCache,
) (item queuedRelayFrame, relayOK bool, localSrc types.PublicKey, localInner []byte, localOK bool) {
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
			TTL: circuit.key.route.TTL, Inner: cd.Inner,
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
	if pType != protocol.PacketMeshCircuitData {
		e.onAuthenticatedInboundDirectRx(hop, frame.Previous, srcEp)
	}
	if frame.Target == e.cryptoMgr.LocalPublicKey() {
		return queuedRelayFrame{}, false, frame.Source, frame.Inner, true
	}
	if frame.TTL <= 1 {
		return
	}
	var canRelay bool
	var maxMbps float64
	if cache != nil {
		canRelay, maxMbps = cache.relayPolicy(e)
	} else {
		canRelay = e.effectiveCanRelay()
		maxMbps = e.stateMgr.Get().MaxRelayMbps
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
	if maxMbps > 0 && !e.allowRelayBandwidth(len(pkt)) {
		return
	}
	frame.TTL--
	nextPeer, ep := circuit.next, circuit.nextEP
	if pType == protocol.PacketMeshCircuitData && e.allowPeerTransport(nextPeer, ep, sourceDirect) {
		var nextPR *peerRuntime
		if cache != nil {
			nextPR = cache.peer(e, nextPeer)
		} else {
			nextPR = e.getPeerRuntime(nextPeer)
		}
		if nextPR == nil {
			return
		}
	} else {
		var ok bool
		nextPeer, ep, ok = e.nextHopForMeshFrame(frame)
		if !ok {
			return
		}
	}
	ownedInner, pb := cloneRelayInnerOwned(frame.Inner)
	frame.Inner = ownedInner
	return queuedRelayFrame{
		nextPeer: nextPeer,
		ep:       ep,
		frame:    frame,
		poolBuf:  pb,
		lease:    lease,
	}, true, types.PublicKey{}, nil, false
}

// deliverRelayedInnerBatch coalesces verified PacketData frames arriving at this
// destination node via either Peer Mesh or Center Relay into parallel batch AEAD
// decryption and WritePacketBatch / async tunWriteLoop (enabling Linux GRO and
// WinTUN batch writes on multi-hop paths).
func (e *Engine) deliverRelayedInnerBatch(srcMode incomingSource, srcs []types.PublicKey, inners [][]byte, lease *time.Time) {
	if len(inners) == 0 || lease == nil || !time.Now().Before(*lease) {
		return
	}
	if len(inners) == 1 {
		e.handleIncomingWirePacket(inners[0], types.Endpoint{}, srcMode, srcs[0], 0)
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
				if plain := e.acceptDecryptedInboundData(peers[i], plains[i], errs[i], types.Endpoint{}, srcMode, srcs[i]); plain != nil {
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
				if plain := e.acceptInboundDataInto(slot[protocol.DataHeaderSize:protocol.DataHeaderSize], pkt, types.Endpoint{}, srcMode, srcs[i]); plain != nil {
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
				if plain := e.acceptInboundData(pkt, types.Endpoint{}, srcMode, srcs[i]); plain != nil {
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
			if plain := e.acceptInboundData(pkt, types.Endpoint{}, srcMode, srcs[i]); plain != nil {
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
		e.handleIncomingWirePacket(pkt, types.Endpoint{}, srcMode, srcs[i], 0)
	}
	flushTUN()
}
