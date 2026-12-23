package exitstream

import (
	"slices"
	"sync"
	"time"
)

const (
	schedulerStreamQuantum = 8  // ~9.3 KiB per stream turn so concurrent flows never HoL-block each other
	schedulerMaxBatch      = 48 // ~56 KiB coalesced batch -> parallel AEAD seal + aligned AnyTLS/TCP flush

	minPeerInFlightBudget  = 512 << 10  // 512 KiB floor so sub-50 Mbps links avoid multi-MiB standing queues
	basePeerInFlightBudget = 2048 << 10 // 2 MiB startup window before measured BDP settles
	maxPeerInFlightBudget  = 16 << 20   // 16 MiB auto-scaled ceiling for multi-hundred-Mbps links
	minStreamShareBytes    = 32 << 10   // Always allow at least 32 KiB per stream so handshakes never stall
)

// BatchSender transmits a burst of marshaled exitstream frames along one peer route.
type BatchSender struct {
	RouteTag any // Comparable route identity; nil selects default peer routing.
	Send     func(frames [][]byte)
}

type queuedFrame struct {
	raw    []byte
	sender BatchSender
}

type frameQueue struct {
	items []queuedFrame
	head  int
}

func (q *frameQueue) take(dst [][]byte, limit int, sender *BatchSender) [][]byte {
	for q.head < len(q.items) && limit > 0 {
		f := q.items[q.head]
		if sender.Send == nil {
			*sender = f.sender
		} else if f.sender.RouteTag != sender.RouteTag {
			break
		}
		dst = append(dst, f.raw)
		q.items[q.head] = queuedFrame{}
		q.head++
		limit--
	}
	if q.head == len(q.items) {
		q.items = q.items[:0]
		q.head = 0
	} else if q.head >= 64 && q.head >= len(q.items)/2 {
		n := copy(q.items, q.items[q.head:])
		clear(q.items[n:])
		q.items = q.items[:n]
		q.head = 0
	}
	return dst
}

type budgetWaiter struct {
	id    uint64
	ready chan struct{}
}

type streamOutQueue struct {
	id       uint64
	prio     frameQueue
	bulk     frameQueue
	inActive bool
	closed   bool
}

// peerScheduler interleaves outbound frames across concurrent streams for the
// same peer in fair round-robin order (prioritizing control and initial
// handshake frames) while enforcing a connection-level BDP in-flight budget so
// concurrent bulk streams never cause outer-socket bufferbloat.
type peerScheduler struct {
	mu      sync.Mutex
	active  []*streamOutQueue
	rrIndex int
	running bool

	inFlight       int64
	budget         int64
	minRTT         time.Duration
	minRTTAt       time.Time
	rateWinStart   time.Time
	rateWinAcked   int64
	activeWriters  map[uint64]int64 // streamID -> current in-flight bytes
	closingWriters map[uint64]bool  // streams that already called CloseWrite (no further writes)
	waiters        []budgetWaiter
}

func newPeerScheduler() *peerScheduler {
	return &peerScheduler{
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
	ps.wakeEligibleLocked()
	ps.mu.Unlock()
}

// Skip writers still over their fair share. Broadcasting to all writers on
// every ACK made each one contend on mu just to enqueue itself again.
func (ps *peerScheduler) wakeEligibleLocked() {
	pending := ps.waiters[:0]
	for _, w := range ps.waiters {
		if ps.allowLocked(w.id, 1) > 0 {
			close(w.ready)
		} else {
			pending = append(pending, w)
		}
	}
	clear(ps.waiters[len(pending):])
	ps.waiters = pending
}

func (ps *peerScheduler) cancelWait(ch <-chan struct{}) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for i, w := range ps.waiters {
		if w.ready == ch {
			ps.waiters = slices.Delete(ps.waiters, i, i+1)
			return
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

	allow := ps.allowLocked(streamID, want)
	if allow <= 0 {
		ch := make(chan struct{})
		ps.waiters = append(ps.waiters, budgetWaiter{streamID, ch})
		return 0, ch
	}
	ps.inFlight += int64(allow)
	ps.activeWriters[streamID] += int64(allow)
	return allow, nil
}

func (ps *peerScheduler) allowLocked(streamID uint64, want int) int {
	curStream := ps.activeWriters[streamID]
	nStreams := len(ps.activeWriters) - len(ps.closingWriters)
	if curStream == 0 || ps.closingWriters[streamID] {
		nStreams++
	}
	if nStreams < 1 {
		nStreams = 1
	}

	// Give a new stream's first 32 KiB (TLS handshake / HTTP request) immediate headroom.
	if curStream < minStreamShareBytes && ps.inFlight < ps.budget+minStreamShareBytes {
		return min(want, int(minStreamShareBytes-curStream))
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
	return int(min(int64(want), peerAvail, streamAvail))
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

	// A peer can migrate from LAN to WAN without changing scheduler.
	// Age even repeated equal minima, so old paths cannot pin the BDP.
	if rttSample > 0 && (ps.minRTT == 0 || rttSample < ps.minRTT || now.Sub(ps.minRTTAt) >= 10*time.Second) {
		ps.minRTT, ps.minRTTAt = rttSample, now
	}
	if ps.rateWinStart.IsZero() {
		ps.rateWinStart = now
	}
	ps.rateWinAcked += int64(bytes)
	if elapsed := now.Sub(ps.rateWinStart); elapsed >= 250*time.Millisecond {
		if ps.minRTT >= 5*time.Millisecond && ps.rateWinAcked >= 64<<10 {
			// BDP * 1.4 headroom: scale up immediately on high-BDP links (>100 Mbps)
			// and decay smoothly down toward true BDP on lower-bandwidth bottlenecks.
			estBDP := int64(float64(ps.rateWinAcked) / elapsed.Seconds() * ps.minRTT.Seconds() * 1.4)
			target := min(max(estBDP, minPeerInFlightBudget), maxPeerInFlightBudget)
			if target >= ps.budget {
				ps.budget = target
			} else {
				ps.budget = max(target, (ps.budget*3+target)/4)
			}
		}
		ps.rateWinStart = now
		ps.rateWinAcked = 0
	}

	ps.wakeEligibleLocked()
	ps.mu.Unlock()
}

func (ps *peerScheduler) enqueue(q *streamOutQueue, sender BatchSender, priority bool, frames ...[]byte) {
	if len(frames) == 0 || sender.Send == nil {
		return
	}
	ps.mu.Lock()
	if q.closed {
		ps.mu.Unlock()
		return
	}
	pending := &q.bulk
	if priority {
		pending = &q.prio
	}
	for _, raw := range frames {
		pending.items = append(pending.items, queuedFrame{raw, sender})
	}
	drain := ps.activateLocked(q, priority)
	ps.mu.Unlock()
	if drain {
		go ps.drain()
	}
}

func (ps *peerScheduler) activateLocked(q *streamOutQueue, priority bool) bool {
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
		return false
	}
	ps.running = true
	return true
}

// finish releases stream resources atomically with replacing pending data by
// the final control frame. A caller that acquires the drainer runs it unlocked.
func (ps *peerScheduler) finish(q *streamOutQueue, terminal queuedFrame) bool {
	ps.mu.Lock()
	streamID := q.id
	if cur := ps.activeWriters[streamID]; cur > 0 {
		ps.inFlight -= cur
		if ps.inFlight < 0 {
			ps.inFlight = 0
		}
		delete(ps.activeWriters, streamID)
		delete(ps.closingWriters, streamID)
	}
	ps.wakeEligibleLocked()
	q.closed = true
	q.prio, q.bulk = frameQueue{}, frameQueue{}
	drain := false
	if terminal.sender.Send != nil {
		q.prio.items = []queuedFrame{terminal}
		drain = ps.activateLocked(q, true)
	}
	ps.mu.Unlock()

	return drain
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
		var chosenSender BatchSender

		// Pass 1: drain priority frames (OPEN/OPEN_ACK/ACK/FIN/RST + initial <32 KiB handshake) first.
		for i := 0; i < len(ps.active) && len(dst) < schedulerMaxBatch; i++ {
			q := ps.active[i]
			dst = q.prio.take(dst, schedulerMaxBatch-len(dst), &chosenSender)
		}

		// Pass 2: fair round-robin across bulk data frames.
		visited := 0
		for len(ps.active) > 0 && len(dst) < schedulerMaxBatch && visited < len(ps.active) {
			if ps.rrIndex >= len(ps.active) {
				ps.rrIndex = 0
			}
			q := ps.active[ps.rrIndex]
			before := len(dst)
			dst = q.bulk.take(dst, min(schedulerStreamQuantum, schedulerMaxBatch-len(dst)), &chosenSender)
			if len(q.prio.items) == 0 && len(q.bulk.items) == 0 {
				q.inActive = false
				ps.active = slices.Delete(ps.active, ps.rrIndex, ps.rrIndex+1)
			} else {
				ps.rrIndex++
			}
			if len(dst) > before {
				visited = 0
			} else if q.inActive {
				visited++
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
