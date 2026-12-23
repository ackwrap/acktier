// Package flowtrack provides bounded, least-recently-used flow tracking.
package flowtrack

import (
	"container/list"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
)

const (
	Capacity        = 65536
	TCPIdle         = 2 * time.Hour
	DatagramIdle    = 3 * time.Minute
	refreshInterval = time.Second
)

func IdleTimeout(proto uint8) time.Duration {
	if proto == pktutil.ProtoTCP {
		return TCPIdle
	}
	return DatagramIdle
}

type entry[K comparable, V any] struct {
	key         K
	value       V
	timeout     time.Duration
	expiresNano atomic.Int64
}

// Table requires callers to serialize mutating access (Record, Lookup, Retain, Reset).
// MatchFast may be called concurrently under a shared read lock when paired with write-locked mutations.
type Table[K comparable, V any] struct {
	index map[K]*list.Element
	order list.List
}

func (t *Table[K, V]) Record(key K, value V, now time.Time, timeout time.Duration) {
	exp := now.Add(timeout).UnixNano()
	if el := t.index[key]; el != nil {
		flow := el.Value.(*entry[K, V])
		flow.key = key
		flow.value = value
		flow.timeout = timeout
		flow.expiresNano.Store(exp)
		t.order.MoveToFront(el)
		return
	}
	if len(t.index) == Capacity {
		t.remove(t.order.Back())
	}
	if t.index == nil {
		t.index = make(map[K]*list.Element)
	}
	ent := &entry[K, V]{key: key, value: value, timeout: timeout}
	ent.expiresNano.Store(exp)
	t.index[key] = t.order.PushFront(ent)
}

func (t *Table[K, V]) Match(key K, now time.Time, touch bool) bool {
	_, ok := t.Lookup(key, now, touch)
	return ok
}

// MatchFast checks whether key is active without mutating the LRU list, safe under a shared RLock.
// needsWriteLock is true when an expired entry should be evicted or its LRU position refreshed.
func (t *Table[K, V]) MatchFast(key K, now time.Time, touch bool) (matched, needsWriteLock bool) {
	_, matched, needsWriteLock = t.LookupFast(key, now, touch)
	return
}

// LookupFast also returns the cached value under the same shared lock.
func (t *Table[K, V]) LookupFast(key K, now time.Time, touch bool) (value V, matched, needsWriteLock bool) {
	if t.index == nil {
		return value, false, false
	}
	el := t.index[key]
	if el == nil {
		return value, false, false
	}
	flow := el.Value.(*entry[K, V])
	nowNano := now.UnixNano()
	exp := flow.expiresNano.Load()
	if nowNano >= exp {
		return value, false, true
	}
	if touch && flow.timeout > refreshInterval && exp-nowNano < int64(flow.timeout-refreshInterval) {
		return flow.value, true, true
	}
	return flow.value, true, false
}

func (t *Table[K, V]) Lookup(key K, now time.Time, touch bool) (value V, found bool) {
	el := t.index[key]
	if el == nil {
		return value, false
	}
	flow := el.Value.(*entry[K, V])
	nowNano := now.UnixNano()
	if nowNano >= flow.expiresNano.Load() {
		t.remove(el)
		return value, false
	}
	if touch {
		flow.expiresNano.Store(now.Add(flow.timeout).UnixNano())
		t.order.MoveToFront(el)
	}
	return flow.value, true
}

func (t *Table[K, V]) Retain(now time.Time, keep func(K, V) bool) {
	nowNano := now.UnixNano()
	for _, el := range t.index {
		flow := el.Value.(*entry[K, V])
		if nowNano >= flow.expiresNano.Load() || !keep(flow.key, flow.value) {
			t.remove(el)
		}
	}
}

func (t *Table[K, V]) Reset() {
	t.index = nil
	t.order.Init()
}

func (t *Table[K, V]) remove(el *list.Element) {
	delete(t.index, el.Value.(*entry[K, V]).key)
	t.order.Remove(el)
}
