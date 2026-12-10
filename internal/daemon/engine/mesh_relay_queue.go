package engine

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

type relayHopQueue struct {
	ring     []queuedRelayFrame
	head     int
	tail     int
	count    int
	notifyCh chan struct{}
	spaceCh  chan struct{}
	stopCh   chan struct{}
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
	mu     sync.Mutex
	closed bool
	hops   map[types.PublicKey]*relayHopQueue
	queued atomic.Int64
	wg     sync.WaitGroup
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

	streamIngress := inProto != "" && !inProto.UsesUDP()
	streamHop := streamIngress || (items[0].ep.Proto != "" && !items[0].ep.Proto.UsesUDP())
	hopCapLimit := relayPerHopFrameLimit
	if streamHop {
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
			m.hops = make(map[types.PublicKey]*relayHopQueue)
		}
		hop := m.hops[nextPeer]
		if hop == nil {
			hop = &relayHopQueue{
				ring:     make([]queuedRelayFrame, relayPerHopFrameLimit),
				notifyCh: make(chan struct{}, 1),
				spaceCh:  make(chan struct{}, 1),
				stopCh:   make(chan struct{}),
			}
			m.hops[nextPeer] = hop
			m.wg.Add(1)
			go m.runHopWorker(e, nextPeer, hop)
		}

		rem := items[pushed:]
		needCap := hop.count + len(rem)
		if needCap > len(hop.ring) && len(hop.ring) < hopCapLimit {
			newCap := len(hop.ring)
			for newCap < needCap && newCap < hopCapLimit {
				newCap <<= 1
			}
			hop.growToLocked(newCap)
		}

		globalAvail := max(0, int(relayGlobalFrameLimit-m.queued.Load()))
		hopAvail := max(0, hopCapLimit-hop.count)
		ringAvail := max(0, len(hop.ring)-hop.count)
		accept := min(len(rem), hopAvail, ringAvail, globalAvail)
		mask := len(hop.ring) - 1
		for i := range accept {
			hop.ring[hop.tail] = rem[i]
			hop.tail = (hop.tail + 1) & mask
		}
		if accept > 0 {
			hop.count += accept
			m.queued.Add(int64(accept))
			pushed += accept
			select {
			case hop.notifyCh <- struct{}{}:
			default:
			}
		}
		if pushed >= len(items) || !streamIngress {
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

func (m *meshRelayQueues) drainHop(hop *relayHopQueue) {
	var dropped []queuedRelayFrame
	m.mu.Lock()
	if hop.count > 0 {
		dropped = make([]queuedRelayFrame, hop.count)
		mask := len(hop.ring) - 1
		for i := range dropped {
			dropped[i] = hop.ring[hop.head]
			hop.ring[hop.head] = queuedRelayFrame{}
			hop.head = (hop.head + 1) & mask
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
		mask := len(hop.ring) - 1
		for i := range n {
			batch[i] = hop.ring[hop.head]
			hop.ring[hop.head] = queuedRelayFrame{}
			hop.head = (hop.head + 1) & mask
		}
		if n > 0 {
			hop.count -= n
			m.queued.Add(-int64(n))
			select {
			case hop.spaceCh <- struct{}{}:
			default:
			}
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
