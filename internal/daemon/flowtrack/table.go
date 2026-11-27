// Package flowtrack provides bounded, least-recently-used flow tracking.
package flowtrack

import (
	"container/list"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
)

const (
	Capacity     = 65536
	TCPIdle      = 2 * time.Hour
	DatagramIdle = 3 * time.Minute
)

func IdleTimeout(proto uint8) time.Duration {
	if proto == pktutil.ProtoTCP {
		return TCPIdle
	}
	return DatagramIdle
}

type entry[K comparable, V any] struct {
	key     K
	value   V
	timeout time.Duration
	expires time.Time
}

// Table requires callers to serialize access. Most recently active entries
// are at the front; inserting at capacity evicts only one entry.
type Table[K comparable, V any] struct {
	index map[K]*list.Element
	order list.List
}

func (t *Table[K, V]) Record(key K, value V, now time.Time, timeout time.Duration) {
	if el := t.index[key]; el != nil {
		*el.Value.(*entry[K, V]) = entry[K, V]{key, value, timeout, now.Add(timeout)}
		t.order.MoveToFront(el)
		return
	}
	if len(t.index) == Capacity {
		t.remove(t.order.Back())
	}
	if t.index == nil {
		t.index = make(map[K]*list.Element)
	}
	t.index[key] = t.order.PushFront(&entry[K, V]{key, value, timeout, now.Add(timeout)})
}

func (t *Table[K, V]) Match(key K, now time.Time, touch bool) bool {
	_, ok := t.Lookup(key, now, touch)
	return ok
}

func (t *Table[K, V]) Lookup(key K, now time.Time, touch bool) (value V, found bool) {
	el := t.index[key]
	if el == nil {
		return value, false
	}
	flow := el.Value.(*entry[K, V])
	if !now.Before(flow.expires) {
		t.remove(el)
		return value, false
	}
	if touch {
		flow.expires = now.Add(flow.timeout)
		t.order.MoveToFront(el)
	}
	return flow.value, true
}

func (t *Table[K, V]) Retain(now time.Time, keep func(K, V) bool) {
	for _, el := range t.index {
		flow := el.Value.(*entry[K, V])
		if !now.Before(flow.expires) || !keep(flow.key, flow.value) {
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
