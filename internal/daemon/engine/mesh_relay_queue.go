package engine

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	relayPrioFrameLimit = 256
	relayMaxBulkSojourn = 30 * time.Millisecond
)

type relayHopQueue struct {
	prioRing  []queuedRelayFrame
	prioHead  int
	prioTail  int
	prioCount int
	ring      []queuedRelayFrame
	head      int
	tail      int
	count     int
	notifyCh  chan struct{}
	spaceCh   chan struct{}
	stopCh    chan struct{}
}

type relayQueueKey struct {
	peer   types.PublicKey
	stream bool
	slot   uint8
	local  bool
}

func streamQueueKey(peer types.PublicKey, item queuedRelayFrame) relayQueueKey {
	key := relayQueueKey{peer: peer, local: item.localPeer != nil}
	key.stream = item.ep.Proto == types.ProtoTCP || item.ep.Proto == types.ProtoAnyTLS
	if key.stream {
		key.slot = item.flowSlot
		if item.priority {
			key.slot = protocol.DataFlowSlotMax + 1
		}
	}
	return key
}

func (hop *relayHopQueue) growToLocked(newCap int) {
	oldCap := len(hop.ring)
	if newCap <= oldCap {
		return
	}
	next := make([]queuedRelayFrame, newCap)
	for i := range hop.count {
		idx := (hop.head + i) & (oldCap - 1)
		next[i] = hop.ring[idx]
	}
	clear(hop.ring)
	hop.ring = next
	hop.head = 0
	hop.tail = hop.count
}

// meshRelayQueues isolates async transit forwarding per next-hop peer using a
// frame-counted ring queue (512 frames for UDP hops, dynamically growing up to
// 4096 frames for high-BDP TCP/AnyTLS hops, 16384 frames global). Single-packet
// bursts coalesce automatically into up-to-64-frame SendBatch calls on egress.
type meshRelayQueues struct {
	mu         sync.Mutex
	closed     bool
	hops       map[relayQueueKey]*relayHopQueue
	peerQueued map[types.PublicKey]int
	queued     atomic.Int64
	wg         sync.WaitGroup
}

func (m *meshRelayQueues) enqueueFrames(e *Engine, nextPeer types.PublicKey, items []queuedRelayFrame) {
	m.enqueueFramesFrom(e, types.ProtoUDP, nextPeer, items)
}

func (m *meshRelayQueues) enqueueFramesFrom(e *Engine, inProto types.TransportProto, nextPeer types.PublicKey, items []queuedRelayFrame) {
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

	nowInit := time.Now().UnixNano()
	for i := range items {
		prio, slot := protocol.ClassifyWireFrame(items[i].frame.Inner)
		items[i].priority = prio
		items[i].flowSlot = slot
		items[i].enqueuedNano = nowInit
	}
	for len(items) > 0 {
		key := streamQueueKey(nextPeer, items[0])
		n := 1
		for n < len(items) && streamQueueKey(nextPeer, items[n]) == key {
			n++
		}
		m.enqueueRun(e, key, inProto, items[:n])
		items = items[n:]
	}
}

func (m *meshRelayQueues) enqueueRun(e *Engine, key relayQueueKey, inProto types.TransportProto, items []queuedRelayFrame) {
	streamIngress := inProto != "" && !inProto.UsesUDP()
	hopCapLimit := relayPerHopFrameLimit
	if streamIngress || items[0].ep.Proto != "" && !items[0].ep.Proto.UsesUDP() {
		hopCapLimit = relayStreamHopFrameLimit
	}
	var deadline time.Time
	var timer *time.Timer
	pushed := 0
	for pushed < len(items) {
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			break
		}
		if m.hops == nil {
			m.hops = make(map[relayQueueKey]*relayHopQueue)
			m.peerQueued = make(map[types.PublicKey]int)
		}
		hop := m.hops[key]
		if hop == nil {
			if len(m.hops) >= 1024 {
				m.mu.Unlock()
				break
			}
			initial, prio := relayPerHopFrameLimit, relayPrioFrameLimit
			if key.stream {
				initial = 16
				if !items[0].priority {
					prio = 0
				}
			}
			hop = &relayHopQueue{
				prioRing: make([]queuedRelayFrame, prio),
				ring:     make([]queuedRelayFrame, initial),
				notifyCh: make(chan struct{}, 1),
				spaceCh:  make(chan struct{}, 1),
				stopCh:   make(chan struct{}),
			}
			m.hops[key] = hop
			m.wg.Add(1)
			go m.runHopWorker(e, key, hop)
		}

		nowNano := time.Now().UnixNano()
		headSojourn := time.Duration(0)
		if hop.count > 0 {
			headTs := hop.ring[hop.head].enqueuedNano
			if headTs > 0 && nowNano > headTs {
				headSojourn = time.Duration(nowNano - headTs)
			}
		}

		// Sojourn-time AQM guard: only scale bulkRing beyond 512 frames toward 4096
		// when downstream actually drains within <30ms (true high-BDP link). On a
		// slower downstream hop (e.g. 1 Gbps hop -> 48 Mbps last mile), cap growth
		// once standing queue exceeds 30ms so upstream TCP feels backpressure instead
		// of piling up 5+ MiB of bufferbloat.
		effBulkCap := hopCapLimit
		if key.stream {
			// A single stalled slot must leave bulk room for the other sockets.
			effBulkCap = hopCapLimit / 4
		}
		if headSojourn >= relayMaxBulkSojourn {
			effBulkCap = max(128, min(len(hop.ring), hop.count))
		} else {
			remBulk := 0
			for _, it := range items[pushed:] {
				if !it.priority {
					remBulk++
				}
			}
			needCap := hop.count + remBulk
			if needCap > len(hop.ring) && len(hop.ring) < effBulkCap {
				newCap := len(hop.ring)
				for newCap < needCap && newCap < effBulkCap {
					newCap <<= 1
				}
				hop.growToLocked(newCap)
			}
		}

		accept := 0
		prioMask := len(hop.prioRing) - 1
		bulkMask := len(hop.ring) - 1
		for _, item := range items[pushed:] {
			globalLimit, peerLimit := relayGlobalFrameLimit, hopCapLimit
			if key.stream && !item.priority {
				globalLimit -= relayPrioFrameLimit
				peerLimit -= relayPrioFrameLimit
			}
			if int(m.queued.Load())+accept >= globalLimit || m.peerQueued[key.peer]+accept >= peerLimit {
				break
			}
			item.enqueuedNano = nowNano
			if item.priority && hop.prioCount < len(hop.prioRing) {
				hop.prioRing[hop.prioTail] = item
				hop.prioTail = (hop.prioTail + 1) & prioMask
				hop.prioCount++
				accept++
				continue
			}
			if hop.count >= effBulkCap || hop.count >= len(hop.ring) {
				break
			}
			hop.ring[hop.tail] = item
			hop.tail = (hop.tail + 1) & bulkMask
			hop.count++
			accept++
		}
		if accept > 0 {
			m.queued.Add(int64(accept))
			m.peerQueued[key.peer] += accept
			pushed += accept
			select {
			case hop.notifyCh <- struct{}{}:
			default:
			}
		}
		if pushed >= len(items) || !streamIngress || key.stream {
			m.mu.Unlock()
			break
		}
		spaceCh := hop.spaceCh
		stopCh := hop.stopCh
		m.mu.Unlock()

		// Propagate short bounded backpressure onto fast upstream TCP/AnyTLS legs
		// (e.g. 1 Gbps datacenter hop -> 150 ms trans-oceanic hop) before tail-dropping,
		// without ever stalling multiplexed streams indefinitely if nextPeer blackholes.
		now := time.Now()
		if deadline.IsZero() {
			deadline = now.Add(relayStreamBackpressureWait)
		}
		wait := deadline.Sub(now)
		if wait <= 0 {
			break
		}
		if timer == nil {
			timer = time.NewTimer(wait)
		} else {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(wait)
		}
		select {
		case <-spaceCh:
		case <-stopCh:
			if timer != nil {
				timer.Stop()
			}
			for i := pushed; i < len(items); i++ {
				items[i].release()
			}
			return
		case <-e.closedCh:
			if timer != nil {
				timer.Stop()
			}
			for i := pushed; i < len(items); i++ {
				items[i].release()
			}
			return
		case <-timer.C:
			timer.Stop()
			for i := pushed; i < len(items); i++ {
				items[i].release()
			}
			return
		}
	}
	if timer != nil {
		timer.Stop()
	}
	for i := pushed; i < len(items); i++ {
		items[i].release()
	}
}

func (m *meshRelayQueues) drainHop(key relayQueueKey, hop *relayHopQueue) {
	var dropped []queuedRelayFrame
	m.mu.Lock()
	total := hop.prioCount + hop.count
	if total > 0 {
		dropped = make([]queuedRelayFrame, 0, total)
		if hop.prioCount > 0 {
			pMask := len(hop.prioRing) - 1
			for range hop.prioCount {
				dropped = append(dropped, hop.prioRing[hop.prioHead])
				hop.prioRing[hop.prioHead] = queuedRelayFrame{}
				hop.prioHead = (hop.prioHead + 1) & pMask
			}
			hop.prioCount = 0
		}
		if hop.count > 0 {
			mask := len(hop.ring) - 1
			for range hop.count {
				dropped = append(dropped, hop.ring[hop.head])
				hop.ring[hop.head] = queuedRelayFrame{}
				hop.head = (hop.head + 1) & mask
			}
			hop.count = 0
		}
		m.queued.Add(-int64(len(dropped)))
		m.peerQueued[key.peer] -= len(dropped)
	}
	if m.peerQueued[key.peer] == 0 {
		delete(m.peerQueued, key.peer)
	}
	m.mu.Unlock()
	for i := range dropped {
		dropped[i].release()
	}
}

func (m *meshRelayQueues) runHopWorker(e *Engine, key relayQueueKey, hop *relayHopQueue) {
	defer m.wg.Done()
	defer m.drainHop(key, hop)

	var batch [maxOutboundBatch]queuedRelayFrame
	idle := time.NewTimer(relayWorkerIdleTimeout)
	defer idle.Stop()

	for {
		// Drain up to 64 ready frames in one lock to maximize UDP GSO/USO and
		// TCP WriteFrames coalescing even when upstream arrives 1 packet at a time.
		// Check retirement under the same lock so a removed/closed hop never sends
		// backlog frames after revocation or reset.
		m.mu.Lock()
		if m.closed || m.hops[key] != hop {
			m.mu.Unlock()
			return
		}
		n := 0
		if hop.prioCount > 0 {
			takePrio := min(hop.prioCount, maxOutboundBatch/2)
			pMask := len(hop.prioRing) - 1
			for range takePrio {
				batch[n] = hop.prioRing[hop.prioHead]
				hop.prioRing[hop.prioHead] = queuedRelayFrame{}
				hop.prioHead = (hop.prioHead + 1) & pMask
				n++
			}
			hop.prioCount -= takePrio
		}
		takeBulk := min(hop.count, maxOutboundBatch-n)
		mask := len(hop.ring) - 1
		for range takeBulk {
			batch[n] = hop.ring[hop.head]
			hop.ring[hop.head] = queuedRelayFrame{}
			hop.head = (hop.head + 1) & mask
			n++
		}
		if takeBulk > 0 {
			hop.count -= takeBulk
			select {
			case hop.spaceCh <- struct{}{}:
			default:
			}
		}
		if n > 0 {
			m.queued.Add(-int64(n))
			m.peerQueued[key.peer] -= n
		}
		m.mu.Unlock()

		if n > 0 {
			if key.local {
				e.flushLocalStreamFrames(batch[:n])
			} else {
				scratch := relayBatchBufPool.Get().(*[maxOutboundBatch][outboundWireBufSize]byte)
				e.flushQueuedRelayFrames(batch[:n], scratch)
				relayBatchBufPool.Put(scratch)
			}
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
			if m.hops[key] == hop {
				delete(m.hops, key)
			}
			m.mu.Unlock()
			return
		case <-idle.C:
			m.mu.Lock()
			if hop.prioCount == 0 && hop.count == 0 && m.hops[key] == hop {
				delete(m.hops, key)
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
	for key, hop := range m.hops {
		if key.peer == peer {
			delete(m.hops, key)
			close(hop.stopCh)
		}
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
