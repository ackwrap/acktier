package mesh

import (
	"bytes"
	"sync"

	"github.com/ackwrap/acktier/pkg/types"
)

const maxForwardCacheEntries = 256

type forwardRouteKey struct {
	dst, excludeA, excludeB types.PublicKey
	maxHops                 int
}

type forwardRouteResult struct {
	route Route
	found bool
}

// Cache only the searches that could not use either precomputed route.
// Each topology snapshot has its own bounded FIFO, including misses.
type forwardRouteCache struct {
	mu      sync.RWMutex
	entries map[forwardRouteKey]forwardRouteResult
	order   []forwardRouteKey
	oldest  int
}

func (s *routeSnapshot) lookupForwardExcluding(self, dst, excludeA, excludeB types.PublicKey, maxHops int) (Route, bool) {
	if bytes.Compare(excludeA[:], excludeB[:]) > 0 {
		excludeA, excludeB = excludeB, excludeA
	}
	key := forwardRouteKey{dst: dst, excludeA: excludeA, excludeB: excludeB, maxHops: maxHops}
	cache := &s.forward
	cache.mu.RLock()
	result, cached := cache.entries[key]
	cache.mu.RUnlock()
	if cached {
		return result.route, result.found
	}

	cache.mu.Lock()
	defer cache.mu.Unlock()
	if result, cached := cache.entries[key]; cached {
		return result.route, result.found
	}
	rt, ok := shortestRouteExcluding(self, dst, s.adj, s.canTransit, excludeA, excludeB, maxHops)
	if cache.entries == nil {
		cache.entries = make(map[forwardRouteKey]forwardRouteResult)
	}
	if len(cache.order) == maxForwardCacheEntries {
		delete(cache.entries, cache.order[cache.oldest])
		cache.order[cache.oldest] = key
		cache.oldest = (cache.oldest + 1) % maxForwardCacheEntries
	} else {
		cache.order = append(cache.order, key)
	}
	cache.entries[key] = forwardRouteResult{route: rt, found: ok}
	return rt, ok
}
