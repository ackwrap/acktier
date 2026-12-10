package engine

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

type localIPSnapshot struct {
	addrs    []netip.Addr
	until    time.Time
	complete bool
}

type localIPCache struct {
	current atomic.Pointer[localIPSnapshot]
	refresh sync.Mutex
}

func (c *localIPCache) invalidate() {
	c.refresh.Lock()
	defer c.refresh.Unlock()
	if prev := c.current.Load(); prev != nil {
		c.current.Store(&localIPSnapshot{addrs: prev.addrs})
	}
}

func (c *localIPCache) load(enumerate func() ([]netip.Addr, error)) *localIPSnapshot {
	if s := c.current.Load(); s != nil && time.Now().Before(s.until) {
		return s
	}
	c.refresh.Lock()
	defer c.refresh.Unlock()
	prev := c.current.Load()
	if prev != nil && time.Now().Before(prev.until) {
		return prev
	}
	addrs, err := enumerate()
	next := &localIPSnapshot{addrs: addrs, complete: err == nil, until: time.Now().Add(5 * time.Second)}
	if err != nil {
		// Never trust a partial interface list for the host protection check.
		// Keep the last complete list and bound retries during OS failures.
		if prev != nil {
			next.addrs = prev.addrs
		}
		next.until = time.Now().Add(250 * time.Millisecond)
	}
	c.current.Store(next)
	return next
}
