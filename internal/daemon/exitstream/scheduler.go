package exitstream

import (
	"sync"
	"time"
)

const (
	schedulerStreamQuantum = 8  // ~9.3 KiB per stream turn so concurrent flows never HoL-block each other
	schedulerMaxBatch      = 48 // ~56 KiB coalesced batch -> parallel AEAD seal + aligned AnyTLS/TCP flush

	basePeerInFlightBudget = 3200 << 10 // 3.125 MiB (~1.6x BDP @ 100 Mbps / 157 ms RTT, absorbs 1-RTT outer loss recovery without stalling)
	maxPeerInFlightBudget  = 16 << 20   // 16 MiB auto-scaled ceiling for multi-hundred-Mbps links
	minStreamShareBytes    = 32 << 10   // Always allow at least 32 KiB per stream so handshakes never stall
)

// BatchSender transmits a burst of marshaled exitstream frames along one peer route.
type BatchSender struct {
	RouteTag uint64
	Send     func(frames [][]byte)
}

type streamOutQueue struct {
	id       uint64
	sender   BatchSender
	prio     [][]byte // Control frames + initial handshake (<32 KiB) dequeued ahead of bulk data
	prioHead int
	frames   [][]byte
	head     int
	inActive bool
}

func (q *streamOutQueue) pending() int {
	return (len(q.prio) - q.prioHead) + (len(q.frames) - q.head)
}

// peerScheduler interleaves outbound frames across concurrent streams for the
// same peer in fair round-robin order (prioritizing control and initial
// handshake frames) while enforcing a connection-level BDP in-flight budget so
// concurrent bulk streams never cause outer-socket bufferbloat.
type peerScheduler struct {
	mu      sync.Mutex
	queues  map[uint64]*streamOutQueue
	active  []*streamOutQueue
	rrIndex int
	running bool

	inFlight       int64
	budget         int64
	minRTT         time.Duration
	rateWinStart   time.Time
	rateWinAcked   int64
	activeWriters  map[uint64]int64 // streamID -> current in-flight bytes
	closingWriters map[uint64]bool  // streams that already called CloseWrite (no further writes)
	waiters        []chan struct{}
}

func newPeerScheduler() *peerScheduler {
	return &peerScheduler{
		queues:         make(map[uint64]*streamOutQueue),
		budget:         basePeerInFlightBudget,
		activeWriters:  make(map[uint64]int64),
		closingWriters: make(map[uint64]bool),
	}
}

func (ps *peerScheduler) markWriteClosed(streamID uint64) {
	ps.mu.Lock()
	if _, ok := ps.activeWriters[streamID]; ok {
		ps.closingWriters[streamID] = true
	}
	waiters := ps.waiters
	ps.waiters = nil
	ps.mu.Unlock()
	for _, ch := range waiters {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// reserveInFlight grants up to want bytes of connection-level in-flight budget
// for streamID, sharing the peer BDP fairly across concurrent active streams.
// Returns 0 alongside a wakeup channel when the stream or peer budget is full.
func (ps *peerScheduler) reserveInFlight(streamID uint64, want int) (int, <-chan struct{}) {
	if want <= 0 {
		return 0, nil
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()

	curStream := ps.activeWriters[streamID]
	nStreams := 0
	for id := range ps.activeWriters {
		if !ps.closingWriters[id] {
			nStreams++
		}
	}
	if curStream == 0 || ps.closingWriters[streamID] {
		nStreams++
	}
	if nStreams < 1 {
		nStreams = 1
	}

	// Give a new stream's first 32 KiB (TLS handshake / HTTP request) immediate headroom.
	if curStream < minStreamShareBytes && ps.inFlight < ps.budget+minStreamShareBytes {
		grant := min(want, int(minStreamShareBytes-curStream))
		ps.inFlight += int64(grant)
		ps.activeWriters[streamID] = curStream + int64(grant)
		return grant, nil
	}

	peerAvail := ps.budget - ps.inFlight
	fairCap := max(int64(minStreamShareBytes), ps.budget/int64(nStreams))
	// Allow a single stream (or streams when others are idle) to use remaining peer budget.
	if nStreams == 1 {
		fairCap = ps.budget
	} else if peerAvail > fairCap {
		fairCap = min(ps.budget, curStream+peerAvail/int64(nStreams))
	}
	streamAvail := fairCap - curStream
	allow := min(int64(want), peerAvail, streamAvail)
	if allow <= 0 {
		ch := make(chan struct{}, 1)
		ps.waiters = append(ps.waiters, ch)
		return 0, ch
	}
	ps.inFlight += allow
	ps.activeWriters[streamID] = curStream + allow
	return int(allow), nil
}

// releaseInFlight returns acked/aborted bytes to the connection-level BDP pool,
// updates the dynamic BDP estimate, and wakes waiting writers in FIFO order.
func (ps *peerScheduler) releaseInFlight(streamID uint64, bytes int, rttSample time.Duration, now time.Time) {
	if bytes <= 0 {
		return
	}
	ps.mu.Lock()
	cur := ps.activeWriters[streamID]
	if int64(bytes) >= cur {
		ps.inFlight -= cur
		delete(ps.activeWriters, streamID)
		delete(ps.closingWriters, streamID)
	} else {
		ps.inFlight -= int64(bytes)
		ps.activeWriters[streamID] = cur - int64(bytes)
	}
	if ps.inFlight < 0 {
		ps.inFlight = 0
	}

	if rttSample > 0 && (ps.minRTT == 0 || rttSample < ps.minRTT) {
		ps.minRTT = rttSample
	}
	if ps.rateWinStart.IsZero() {
		ps.rateWinStart = now
	}
	ps.rateWinAcked += int64(bytes)
	if elapsed := now.Sub(ps.rateWinStart); elapsed >= 250*time.Millisecond {
		if ps.minRTT >= 5*time.Millisecond {
			// BDP * 1.35 headroom so higher-bandwidth links (>100 Mbps) auto-scale cleanly.
			estBDP := int64(float64(ps.rateWinAcked) / elapsed.Seconds() * ps.minRTT.Seconds() * 1.35)
			ps.budget = min(max(estBDP, basePeerInFlightBudget), maxPeerInFlightBudget)
		}
		ps.rateWinStart = now
		ps.rateWinAcked = 0
	}

	waiters := ps.waiters
	ps.waiters = nil
	ps.mu.Unlock()

	for _, ch := range waiters {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (ps *peerScheduler) enqueue(streamID uint64, sender BatchSender, priority bool, frames ...[]byte) {
	if len(frames) == 0 || sender.Send == nil {
		return
	}
	ps.mu.Lock()
	q := ps.queues[streamID]
	if q == nil {
		q = &streamOutQueue{id: streamID}
		ps.queues[streamID] = q
	}
	q.sender = sender
	if priority {
		q.prio = append(q.prio, frames...)
	} else {
		q.frames = append(q.frames, frames...)
	}
	if !q.inActive {
		q.inActive = true
		if priority {
			// Insert priority stream right at current rrIndex so handshakes go out next.
			idx := min(ps.rrIndex, len(ps.active))
			ps.active = append(ps.active, nil)
			copy(ps.active[idx+1:], ps.active[idx:])
			ps.active[idx] = q
		} else {
			ps.active = append(ps.active, q)
		}
	}
	if ps.running {
		ps.mu.Unlock()
		return
	}
	ps.running = true
	ps.mu.Unlock()

	ps.drain()
}

func (ps *peerScheduler) removeStream(streamID uint64) {
	ps.mu.Lock()
	if cur := ps.activeWriters[streamID]; cur > 0 {
		ps.inFlight -= cur
		if ps.inFlight < 0 {
			ps.inFlight = 0
		}
		delete(ps.activeWriters, streamID)
		delete(ps.closingWriters, streamID)
	}
	waiters := ps.waiters
	ps.waiters = nil
	q := ps.queues[streamID]
	if q != nil {
		delete(ps.queues, streamID)
		clear(q.prio)
		q.prio = nil
		q.prioHead = 0
		clear(q.frames)
		q.frames = nil
		q.head = 0
	}
	ps.mu.Unlock()

	for _, ch := range waiters {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (ps *peerScheduler) drain() {
	var batch [schedulerMaxBatch][]byte
	for {
		ps.mu.Lock()
		n, sender := ps.popFairBatchLocked(batch[:0])
		if n == 0 {
			ps.running = false
			ps.mu.Unlock()
			return
		}
		ps.mu.Unlock()

		if sender.Send != nil {
			sender.Send(batch[:n])
		}
		clear(batch[:n])
	}
}

func (ps *peerScheduler) popFairBatchLocked(dst [][]byte) (int, BatchSender) {
	for len(ps.active) > 0 {
		if ps.rrIndex >= len(ps.active) {
			ps.rrIndex = 0
		}
		var (
			chosenSender BatchSender
			hasSender    bool
		)

		// Pass 1: drain priority frames (OPEN/OPEN_ACK/ACK/FIN/RST + initial <32 KiB handshake) first.
		for i := 0; i < len(ps.active) && len(dst) < schedulerMaxBatch; i++ {
			q := ps.active[i]
			if ps.queues[q.id] != q {
				continue
			}
			pAvail := len(q.prio) - q.prioHead
			if pAvail <= 0 {
				continue
			}
			if !hasSender {
				chosenSender = q.sender
				hasSender = true
			} else if q.sender.RouteTag != chosenSender.RouteTag {
				continue
			}
			take := min(pAvail, schedulerMaxBatch-len(dst))
			for k := range take {
				dst = append(dst, q.prio[q.prioHead+k])
				q.prio[q.prioHead+k] = nil
			}
			q.prioHead += take
			if q.prioHead >= len(q.prio) {
				q.prio = q.prio[:0]
				q.prioHead = 0
			}
		}

		// Pass 2: fair round-robin across bulk data frames.
		startIdx := ps.rrIndex
		visited := 0
		for len(ps.active) > 0 && len(dst) < schedulerMaxBatch && visited < len(ps.active) {
			if ps.rrIndex >= len(ps.active) {
				ps.rrIndex = 0
			}
			q := ps.active[ps.rrIndex]
			if ps.queues[q.id] != q || q.pending() <= 0 {
				q.inActive = false
				ps.active = append(ps.active[:ps.rrIndex], ps.active[ps.rrIndex+1:]...)
				if ps.rrIndex < startIdx && startIdx > 0 {
					startIdx--
				}
				continue
			}
			avail := len(q.frames) - q.head
			if avail <= 0 {
				// Only priority frames remain for another RouteTag.
				ps.rrIndex++
				visited++
				continue
			}
			if !hasSender {
				chosenSender = q.sender
				hasSender = true
			} else if q.sender.RouteTag != chosenSender.RouteTag {
				ps.rrIndex++
				visited++
				continue
			}

			take := min(avail, schedulerStreamQuantum, schedulerMaxBatch-len(dst))
			for i := range take {
				dst = append(dst, q.frames[q.head+i])
				q.frames[q.head+i] = nil
			}
			q.head += take
			if q.head >= len(q.frames) {
				q.frames = q.frames[:0]
				q.head = 0
			} else if q.head >= 64 && q.head*2 >= len(q.frames) {
				rem := copy(q.frames, q.frames[q.head:])
				clear(q.frames[rem:])
				q.frames = q.frames[:rem]
				q.head = 0
			}
			if q.pending() <= 0 {
				q.inActive = false
				ps.active = append(ps.active[:ps.rrIndex], ps.active[ps.rrIndex+1:]...)
				if ps.rrIndex < startIdx && startIdx > 0 {
					startIdx--
				}
			} else {
				ps.rrIndex++
				visited = 0
			}
		}
		if len(dst) > 0 {
			return len(dst), chosenSender
		}
		if len(ps.active) == 0 {
			break
		}
	}
	return 0, BatchSender{}
}
