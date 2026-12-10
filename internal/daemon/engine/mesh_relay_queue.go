package engine

import (
	"container/list"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	relayPrioFrameLimit           = 256
	relayMaxBulkSojourn           = 30 * time.Millisecond
	relayBulkWriters              = 256
	relayPriorityWriters          = 32
	relayReliableBackpressureWait = 250 * time.Millisecond
	// Local exitstream frames are already bounded by exitstream's per-peer
	// in-flight budget (<= 16 MiB, ~14k frames). This is only a safety net.
	localReliableFrameLimit = 32768
)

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

// Rings allocate only for admitted frames. Capacity is independent of the
// current admission limit: even an aged one-frame ring can accept a full batch.
type relayFrameRing struct {
	frames      []queuedRelayFrame
	head, count int
}

func (r *relayFrameRing) push(f queuedRelayFrame) {
	if r.count == len(r.frames) {
		next := make([]queuedRelayFrame, max(1, 2*r.count))
		first := copy(next, r.frames[r.head:])
		copy(next[first:], r.frames[:r.head])
		r.frames, r.head = next, 0
	}
	r.frames[(r.head+r.count)&(len(r.frames)-1)] = f
	r.count++
}

func (r *relayFrameRing) pop() queuedRelayFrame {
	f := r.frames[r.head]
	r.frames[r.head] = queuedRelayFrame{}
	r.head = (r.head + 1) & (len(r.frames) - 1)
	r.count--
	return f
}

type relayHopQueue struct {
	key            relayQueueKey
	bulk, priority relayFrameRing
	ready          *list.Element
	class          int
	writing        bool
}

// A shard is cheap queued work, not a dedicated goroutine. At most one writer
// owns it through the socket write. Drained shards retire immediately; ready
// shards rotate after each batch. Bulk cannot consume the priority writers.
type meshRelayQueues struct {
	mu         sync.Mutex
	closed     bool
	hops       map[relayQueueKey]*relayHopQueue
	peerQueued map[types.PublicKey]int
	ready      [2]list.List
	writers    [2]int
	queued     atomic.Int64
	wg         sync.WaitGroup
	space      chan struct{} // lazy broadcast, including cross-shard budget releases
	waiters    map[*relayQueueWait]struct{}
	// Unmetered local exitstream frames per next hop; never charged to relay budgets.
	localReliable map[types.PublicKey]int
}

func isLocalReliable(key relayQueueKey, f queuedRelayFrame) bool {
	return key.local && key.stream && !f.priority && !protocol.CarriesIPData(f.frame.Inner)
}

type relayQueueWait struct {
	peer    types.PublicKey
	started time.Time
	retired bool // under mu; reset/revocation also broadcasts space
}

// frameWaitCap bounds how long a producer may wait for an unadmitted frame.
// Local producers never wait: TUN and exit-gateway loops are shared by every
// peer, slot and ICMP/DNS probe, so a full slot drops its own IP overflow
// (per-flow AQM). Local exitstream frames are always admitted instead.
func frameWaitCap(inProto types.TransportProto, key relayQueueKey, f queuedRelayFrame) time.Duration {
	if f.localPeer != nil || inProto == "" || inProto.UsesUDP() || f.lease == nil {
		return 0
	}
	if key.stream && !protocol.CarriesIPData(f.frame.Inner) {
		return relayReliableBackpressureWait
	}
	return relayStreamBackpressureWait
}

func (m *meshRelayQueues) enqueueFrames(e *Engine, peer types.PublicKey, items []queuedRelayFrame) {
	m.enqueueFramesFrom(e, types.ProtoUDP, peer, items)
}

func (m *meshRelayQueues) enqueueFramesFrom(e *Engine, inProto types.TransportProto, peer types.PublicKey, items []queuedRelayFrame) {
	if len(items) == 0 {
		return
	}
	for i := range items {
		items[i].priority, items[i].flowSlot = protocol.ClassifyWireFrame(items[i].frame.Inner)
	}
	// Try every slot before waiting on any of them. Compact only the unwritten
	// suffixes, in original order, so backpressure cannot hide an admissible Ping
	// or download behind another full ring in this batch.
	var wait *relayQueueWait
	var timer *time.Timer
	for len(items) > 0 {
		m.mu.Lock()
		if m.closed || wait != nil && wait.retired {
			m.mu.Unlock()
			break
		}
		if m.hops == nil {
			m.hops = make(map[relayQueueKey]*relayHopQueue)
			m.peerQueued = make(map[types.PublicKey]int)
		}
		now := time.Now()
		var maxWait time.Duration
		remaining := items[:0]
		for _, f := range items {
			if !e.isLeaseActive(f.lease) {
				f.release()
				continue
			}
			if m.admitLocked(e, peer, inProto, f, now) {
				continue
			}
			started := now
			if wait != nil {
				started = wait.started
			}
			// One absolute deadline per frame: min(first wait + class cap, lease).
			deadline := started.Add(frameWaitCap(inProto, streamQueueKey(peer, f), f))
			if f.lease.Before(deadline) {
				deadline = *f.lease
			}
			w := deadline.Sub(now)
			if w <= 0 {
				f.release()
				continue
			}
			if w > maxWait {
				maxWait = w
			}
			remaining = append(remaining, f)
		}
		items = remaining
		if len(items) == 0 {
			m.mu.Unlock()
			break
		}
		if wait == nil {
			wait = &relayQueueWait{peer: peer, started: now}
			if m.waiters == nil {
				m.waiters = make(map[*relayQueueWait]struct{})
			}
			m.waiters[wait] = struct{}{}
			timer = time.NewTimer(maxWait)
		} else {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(maxWait)
		}
		if m.space == nil {
			m.space = make(chan struct{})
		}
		space := m.space
		m.mu.Unlock()
		select {
		case <-space:
			continue
		case <-timer.C:
		case <-e.closedCh:
		}
		break
	}
	if wait != nil {
		timer.Stop()
		m.mu.Lock()
		delete(m.waiters, wait)
		m.mu.Unlock()
	}
	for i := range items {
		items[i].release()
	}
}

func (m *meshRelayQueues) admitLocked(e *Engine, peer types.PublicKey, inProto types.TransportProto, f queuedRelayFrame, now time.Time) bool {
	key := streamQueueKey(peer, f)
	peerLimit := relayPerHopFrameLimit
	if key.stream || inProto != "" && !inProto.UsesUDP() {
		peerLimit = relayStreamHopFrameLimit
	}
	bulkLimit := peerLimit
	if key.stream {
		bulkLimit /= 4
	}
	globalLimit := relayGlobalFrameLimit
	if !f.priority {
		globalLimit -= relayPrioFrameLimit
		if key.stream {
			peerLimit -= relayPrioFrameLimit
		}
	} else if !key.stream {
		peerLimit += relayPrioFrameLimit
	}
	f.enqueuedNano = now.UnixNano()
	if isLocalReliable(key, f) {
		// Never block exitstream's per-peer drainer or drop a reliable frame:
		// a full slot only delays its own stream, others keep progressing.
		if m.localReliable[peer] >= localReliableFrameLimit {
			return false
		}
		if m.localReliable == nil {
			m.localReliable = make(map[types.PublicKey]int)
		}
		f.unmetered = true
		m.localReliable[peer]++
		m.hopLocked(key).bulk.push(f)
		m.scheduleLocked(e, m.hops[key], -1)
		return true
	}
	if m.queued.Load() >= int64(globalLimit) || m.peerQueued[peer] >= peerLimit {
		return false
	}
	h := m.hopLocked(key)
	if f.priority {
		if h.priority.count >= relayPrioFrameLimit {
			return false
		}
		h.priority.push(f)
	} else {
		if h.bulk.count > 0 && f.enqueuedNano-h.bulk.frames[h.bulk.head].enqueuedNano >= int64(relayMaxBulkSojourn) {
			bulkLimit = min(bulkLimit, max(2*maxOutboundBatch, h.bulk.count))
		}
		if h.bulk.count >= bulkLimit {
			return false
		}
		h.bulk.push(f)
	}
	m.queued.Add(1)
	m.peerQueued[peer]++
	m.scheduleLocked(e, h, -1)
	return true
}

func (m *meshRelayQueues) scheduleLocked(e *Engine, h *relayHopQueue, currentWriter int) {
	if h.writing {
		return
	}
	class, limit := 0, relayBulkWriters
	if h.priority.count > 0 {
		class, limit = 1, relayPriorityWriters
	}
	if h.ready != nil {
		if h.class == class {
			return
		}
		m.ready[h.class].Remove(h.ready)
	}
	h.class = class
	h.ready = m.ready[class].PushBack(h)
	if currentWriter != class && m.writers[class] < limit {
		m.writers[class]++
		m.wg.Add(1)
		go m.runWriter(e, class)
	}
}

func (m *meshRelayQueues) runWriter(e *Engine, class int) {
	defer m.wg.Done()
	var batch [maxOutboundBatch]queuedRelayFrame
	m.mu.Lock()
	for m.ready[class].Len() != 0 {
		h := m.ready[class].Remove(m.ready[class].Front()).(*relayHopQueue)
		h.ready = nil
		h.writing = true
		n := 0
		for n < maxOutboundBatch && h.priority.count > 0 {
			batch[n] = h.priority.pop()
			n++
		}
		// A priority writer never takes a queued bulk batch.
		if n == 0 {
			for n < maxOutboundBatch && h.bulk.count > 0 {
				batch[n] = h.bulk.pop()
				n++
			}
		}
		m.releaseFramesLocked(h.key.peer, batch[:n])
		m.mu.Unlock()
		if h.key.local {
			e.flushLocalStreamFrames(batch[:n])
		} else {
			scratch := relayBatchBufPool.Get().(*[maxOutboundBatch][outboundWireBufSize]byte)
			e.flushQueuedRelayFrames(batch[:n], scratch)
			relayBatchBufPool.Put(scratch)
		}
		for i := range n {
			batch[i].release()
		}
		clear(batch[:n])
		m.mu.Lock()
		h.writing = false
		if m.hops[h.key] == h {
			if h.bulk.count+h.priority.count == 0 {
				delete(m.hops, h.key)
			} else {
				m.scheduleLocked(e, h, class)
			}
		}
	}
	m.writers[class]--
	m.mu.Unlock()
}

func (m *meshRelayQueues) hopLocked(key relayQueueKey) *relayHopQueue {
	h := m.hops[key]
	if h == nil {
		h = &relayHopQueue{key: key}
		m.hops[key] = h
	}
	return h
}

func (m *meshRelayQueues) releaseFramesLocked(peer types.PublicKey, frames []queuedRelayFrame) {
	local := 0
	for i := range frames {
		if frames[i].unmetered {
			local++
		}
	}
	if local != 0 {
		if m.localReliable[peer] -= local; m.localReliable[peer] <= 0 {
			delete(m.localReliable, peer)
		}
	}
	m.releaseBudgetLocked(peer, len(frames)-local)
}

func (m *meshRelayQueues) releaseBudgetLocked(peer types.PublicKey, n int) {
	m.queued.Add(-int64(n))
	m.peerQueued[peer] -= n
	if m.peerQueued[peer] == 0 {
		delete(m.peerQueued, peer)
	}
	if m.space != nil {
		close(m.space)
		m.space = nil
	}
}

func (m *meshRelayQueues) retireLocked(peer types.PublicKey, all bool) {
	for key, h := range m.hops {
		if !all && key.peer != peer {
			continue
		}
		delete(m.hops, key)
		if h.ready != nil {
			m.ready[h.class].Remove(h.ready)
			h.ready = nil
		}
		for _, r := range []*relayFrameRing{&h.priority, &h.bulk} {
			frames := make([]queuedRelayFrame, 0, r.count)
			for r.count > 0 {
				frames = append(frames, r.pop())
			}
			m.releaseFramesLocked(key.peer, frames)
			for i := range frames {
				frames[i].release()
			}
		}
	}
	for w := range m.waiters {
		if all || w.peer == peer {
			w.retired = true
		}
	}
	if m.space != nil {
		close(m.space)
		m.space = nil
	}
}

func (m *meshRelayQueues) removePeer(peer types.PublicKey) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.retireLocked(peer, false)
}

func (m *meshRelayQueues) reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.retireLocked(types.PublicKey{}, true)
}

func (m *meshRelayQueues) close() {
	m.mu.Lock()
	m.closed = true
	m.retireLocked(types.PublicKey{}, true)
	m.mu.Unlock()
	m.wg.Wait()
}
