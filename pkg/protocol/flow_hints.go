package protocol

import (
	"sync"
	"sync/atomic"
	"time"
)

const (
	hintShards    = 32
	hintsPerShard = 8192 / hintShards
)

// FlowHints belongs to an authorized end-to-end peer, across cipher rekeys.
// Hits never take an admission lock. Only the opaque slot leaves this node.
type FlowHints struct {
	shards  [hintShards]hintShard
	count   [DataFlowSlotMax + 1]atomic.Int32
	traffic [DataFlowSlotMax + 1]atomic.Uint64 // upper 32 bits: Unix second; lower 32: bytes
}

type hintShard struct {
	pins      sync.Map   // uint64 -> *flowPin
	mu        sync.Mutex // admission and eviction only
	size      int
	nextSweep int64
}

type flowPin struct {
	slot    uint8
	seen    atomic.Int64
	closing atomic.Bool
}

func (p *flowPin) valid(sec int64, opening bool) bool {
	age := sec - p.seen.Load()
	if p.closing.Load() {
		return !opening && age <= 3
	}
	return age <= 90
}

func (h *FlowHints) Flags(p []byte) byte              { return h.FlagsAt(p, time.Now().Unix()) }
func (h *FlowHints) FlagsAt(p []byte, sec int64) byte { return h.classifyAndCount(p, 0, sec) }
func (h *FlowHints) Observe(p []byte, flags byte)     { h.ObserveAt(p, flags, time.Now().Unix()) }
func (h *FlowHints) ObserveAt(p []byte, flags byte, sec int64) {
	if _, prio, slot := DecodeDataFlags(flags); h != nil && !prio && slot != 0 {
		h.classifyAndCount(p, slot, sec)
	}
}

// Both directions contribute to the local slot's traffic estimate. Counters
// are independent, and a slow crypto worker cannot roll a newer window back.
func (h *FlowHints) classifyAndCount(p []byte, preferred uint8, sec int64) byte {
	flags := classifyData(p, h, preferred, sec)
	_, _, slot := DecodeDataFlags(flags)
	if h == nil || slot == 0 {
		return flags
	}
	window := uint64(sec) << 32
	counter := &h.traffic[slot]
	for {
		old := counter.Load()
		if old>>32 > window>>32 {
			break
		}
		bytes := uint64(len(p))
		if old>>32 == window>>32 {
			bytes += uint64(uint32(old))
		}
		if counter.CompareAndSwap(old, window|min(bytes, 1<<32-1)) {
			break
		}
	}
	return flags
}

func (h *FlowHints) slot(key uint64, preferred uint8, sec int64, opening, closing bool) uint8 {
	if key == 0 {
		return 0
	}
	if h == nil {
		return slotFromHash64(key)
	}
	s := &h.shards[key%hintShards]
	val, ok := s.pins.Load(key)
	var p *flowPin
	if ok && val.(*flowPin).valid(sec, opening) {
		p = val.(*flowPin)
	} else {
		p = h.admit(s, key, preferred, sec, opening)
	}
	if p.seen.Load() < sec {
		p.seen.Store(sec)
	}
	if closing {
		p.closing.Store(true)
	}
	return p.slot
}

func (h *FlowHints) admit(s *hintShard, key uint64, preferred uint8, sec int64, opening bool) *flowPin {
	s.mu.Lock()
	defer s.mu.Unlock()
	remove := func(k uint64, p *flowPin) {
		s.pins.Delete(k)
		h.count[p.slot].Add(-1)
		s.size--
	}
	if v, ok := s.pins.Load(key); ok {
		p := v.(*flowPin)
		if p.valid(sec, opening) {
			return p
		}
		remove(key, p)
	}
	if sec >= s.nextSweep || s.size >= hintsPerShard {
		var oldest *flowPin
		var oldKey uint64
		s.pins.Range(func(k, v any) bool {
			p := v.(*flowPin)
			if !p.valid(sec, false) {
				remove(k.(uint64), p)
			} else if oldest == nil || p.closing.Load() && !oldest.closing.Load() ||
				p.closing.Load() == oldest.closing.Load() && p.seen.Load() < oldest.seen.Load() {
				oldest, oldKey = p, k.(uint64)
			}
			return true
		})
		if s.size >= hintsPerShard {
			remove(oldKey, oldest)
		}
		s.nextSweep = sec + 5
	}
	if preferred == 0 {
		preferred = h.reserve(key, sec)
	} else {
		h.count[preferred].Add(1)
	}
	p := &flowPin{slot: preferred}
	p.seen.Store(sec)
	s.pins.Store(key, p)
	s.size++
	return p
}

func (h *FlowHints) reserve(key uint64, sec int64) uint8 {
	start := slotFromHash64(key)
	best := start
	var bestScore uint64
	for n := range DataFlowSlotMax {
		i := uint8(1 + (int(start)-1+n)%DataFlowSlotMax)
		if h.count[i].CompareAndSwap(0, 1) {
			return i
		}
		score := uint64(h.count[i].Load()) * (64 << 10)
		recent := h.traffic[i].Load()
		if int64(recent>>32) >= sec-1 {
			score += uint64(uint32(recent))
		}
		if n == 0 || score < bestScore {
			best, bestScore = i, score
		}
	}
	h.count[best].Add(1)
	return best
}
