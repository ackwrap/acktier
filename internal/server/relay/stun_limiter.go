package relay

import (
	"math"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultSTUNPerIPRate          = 2.0
	defaultSTUNPerIPBurst         = 16
	defaultSTUNPerPrefixRate      = 20.0
	defaultSTUNPerPrefixBurst     = 64
	defaultSTUNGlobalRate         = 20000.0
	defaultSTUNGlobalBurst        = 4096
	defaultSTUNMaxTrackedIPs      = 16384
	defaultSTUNMaxTrackedPrefixes = 8192

	stunLimiterIdleTTL       = 2 * time.Minute
	stunLimiterSweepInterval = 30 * time.Second

	noBucketIdx int32 = -1
)

// STUNRateLimitConfig configures multi-tier token-bucket rate limiting for
// public STUN/NAT-probe UDP listeners. Zero or negative numeric values fall
// back to DefaultSTUNRateLimitConfig().
type STUNRateLimitConfig struct {
	PerIPRate          float64
	PerIPBurst         int
	PerPrefixRate      float64
	PerPrefixBurst     int
	GlobalRate         float64
	GlobalBurst        int
	MaxTrackedIPs      int
	MaxTrackedPrefixes int
	ExemptLoopback     bool
	Now                func() time.Time
}

// DefaultSTUNRateLimitConfig returns production defaults tuned to accommodate
// legitimate client startup and dual-port RFC 5780 probes while capping abuse
// and bounding memory under spoofed-IP floods.
func DefaultSTUNRateLimitConfig() STUNRateLimitConfig {
	return STUNRateLimitConfig{
		PerIPRate:          defaultSTUNPerIPRate,
		PerIPBurst:         defaultSTUNPerIPBurst,
		PerPrefixRate:      defaultSTUNPerPrefixRate,
		PerPrefixBurst:     defaultSTUNPerPrefixBurst,
		GlobalRate:         defaultSTUNGlobalRate,
		GlobalBurst:        defaultSTUNGlobalBurst,
		MaxTrackedIPs:      defaultSTUNMaxTrackedIPs,
		MaxTrackedPrefixes: defaultSTUNMaxTrackedPrefixes,
		ExemptLoopback:     true,
	}
}

func normalizeSTUNRateLimitConfig(cfg STUNRateLimitConfig) STUNRateLimitConfig {
	def := DefaultSTUNRateLimitConfig()
	if !(cfg.PerIPRate > 0) {
		cfg.PerIPRate = def.PerIPRate
	}
	if cfg.PerIPBurst <= 0 {
		cfg.PerIPBurst = def.PerIPBurst
	}
	if !(cfg.PerPrefixRate > 0) {
		cfg.PerPrefixRate = def.PerPrefixRate
	}
	if cfg.PerPrefixBurst <= 0 {
		cfg.PerPrefixBurst = def.PerPrefixBurst
	}
	if !(cfg.GlobalRate > 0) {
		cfg.GlobalRate = def.GlobalRate
	}
	if cfg.GlobalBurst <= 0 {
		cfg.GlobalBurst = def.GlobalBurst
	}
	if cfg.MaxTrackedIPs <= 0 {
		cfg.MaxTrackedIPs = def.MaxTrackedIPs
	} else if cfg.MaxTrackedIPs > math.MaxInt32 {
		cfg.MaxTrackedIPs = math.MaxInt32
	}
	if cfg.MaxTrackedPrefixes <= 0 {
		cfg.MaxTrackedPrefixes = def.MaxTrackedPrefixes
	} else if cfg.MaxTrackedPrefixes > math.MaxInt32 {
		cfg.MaxTrackedPrefixes = math.MaxInt32
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return cfg
}

// stunIPKey is a pointer-free canonical IP key produced from an unmapped
// netip.Addr via As16(). Because IPv4-in-IPv6 addresses are unmapped first,
// IPv4 and genuine IPv6 addresses occupy disjoint regions of the 16-byte space.
type stunIPKey [16]byte

// stunPrefixKey is a pointer-free prefix key: bytes 0..2 with byte 7 == 0 for
// IPv4 /24 prefixes, and bytes 0..6 with byte 7 == 1 for IPv6 /56 prefixes.
type stunPrefixKey [8]byte

func makeSTUNPrefixKey(addr netip.Addr) stunPrefixKey {
	var key stunPrefixKey
	if addr.Is4() {
		ip4 := addr.As4()
		key[0] = ip4[0]
		key[1] = ip4[1]
		key[2] = ip4[2]
		return key
	}
	ip6 := addr.As16()
	copy(key[:7], ip6[:7])
	key[7] = 1
	return key
}

type bucketEntry[K comparable] struct {
	key      K
	tokens   float64
	lastNano int64
	prev     int32
	next     int32
}

// bucketTable is a bounded-capacity, allocation-light LRU table of token
// buckets backed by a contiguous slice and an intrusive index doubly-linked
// list. Because entries are kept in MRU-to-LRU order, both idle expiration and
// hard-cap eviction operate from the tail without scanning active entries.
type bucketTable[K comparable] struct {
	rate       float64
	burst      float64
	maxEntries int
	idleTTL    int64

	index   map[K]int32
	entries []bucketEntry[K]
	free    []int32
	head    int32
	tail    int32
}

func newBucketTable[K comparable](rate float64, burst int, maxEntries int, idleTTL time.Duration) bucketTable[K] {
	return bucketTable[K]{
		rate:       rate,
		burst:      float64(burst),
		maxEntries: maxEntries,
		idleTTL:    idleTTL.Nanoseconds(),
		head:       noBucketIdx,
		tail:       noBucketIdx,
	}
}

func refillTokens(tokens float64, lastNano, nowNano int64, rate, burst float64) float64 {
	if nowNano > lastNano {
		elapsed := float64(nowNano-lastNano) / float64(time.Second)
		tokens += elapsed * rate
		if tokens > burst {
			tokens = burst
		}
	}
	return tokens
}

func (t *bucketTable[K]) peek(key K, nowNano int64) (idx int32, tokens float64, exists bool) {
	if t.index != nil {
		if idx, ok := t.index[key]; ok {
			e := &t.entries[idx]
			return idx, refillTokens(e.tokens, e.lastNano, nowNano, t.rate, t.burst), true
		}
	}
	return noBucketIdx, t.burst, false
}

func (t *bucketTable[K]) updateExisting(idx int32, tokens float64, nowNano int64) {
	e := &t.entries[idx]
	e.tokens = tokens
	e.lastNano = nowNano
	t.moveToFront(idx)
}

func (t *bucketTable[K]) insert(key K, tokens float64, nowNano int64) {
	if t.maxEntries <= 0 {
		return
	}
	if t.index == nil {
		capHint := t.maxEntries
		if capHint > 64 {
			capHint = 64
		}
		t.index = make(map[K]int32, capHint)
	}
	var idx int32
	switch {
	case len(t.free) > 0:
		last := len(t.free) - 1
		idx = t.free[last]
		t.free = t.free[:last]
		t.entries[idx] = bucketEntry[K]{
			key:      key,
			tokens:   tokens,
			lastNano: nowNano,
			prev:     noBucketIdx,
			next:     noBucketIdx,
		}
		t.pushFront(idx)
	case len(t.entries) < t.maxEntries:
		idx = int32(len(t.entries))
		t.entries = append(t.entries, bucketEntry[K]{
			key:      key,
			tokens:   tokens,
			lastNano: nowNano,
			prev:     noBucketIdx,
			next:     noBucketIdx,
		})
		t.pushFront(idx)
	default:
		// Hard capacity reached: evict the least-recently-used tail entry and
		// reuse its slot in place without allocating.
		idx = t.tail
		delete(t.index, t.entries[idx].key)
		t.entries[idx].key = key
		t.entries[idx].tokens = tokens
		t.entries[idx].lastNano = nowNano
		t.moveToFront(idx)
	}
	t.index[key] = idx
}

func (t *bucketTable[K]) pushFront(idx int32) {
	e := &t.entries[idx]
	e.prev = noBucketIdx
	e.next = t.head
	if t.head != noBucketIdx {
		t.entries[t.head].prev = idx
	} else {
		t.tail = idx
	}
	t.head = idx
}

func (t *bucketTable[K]) moveToFront(idx int32) {
	if idx == t.head {
		return
	}
	e := &t.entries[idx]
	if e.prev != noBucketIdx {
		t.entries[e.prev].next = e.next
	}
	if e.next != noBucketIdx {
		t.entries[e.next].prev = e.prev
	} else {
		t.tail = e.prev
	}
	e.prev = noBucketIdx
	e.next = t.head
	if t.head != noBucketIdx {
		t.entries[t.head].prev = idx
	} else {
		t.tail = idx
	}
	t.head = idx
}

func (t *bucketTable[K]) removeTail() {
	idx := t.tail
	if idx == noBucketIdx {
		return
	}
	e := &t.entries[idx]
	delete(t.index, e.key)
	prev := e.prev
	if prev != noBucketIdx {
		t.entries[prev].next = noBucketIdx
		t.tail = prev
	} else {
		t.head = noBucketIdx
		t.tail = noBucketIdx
	}
	e.prev = noBucketIdx
	e.next = noBucketIdx
	t.free = append(t.free, idx)
}

func (t *bucketTable[K]) sweepIdle(nowNano int64) {
	for t.tail != noBucketIdx {
		e := &t.entries[t.tail]
		if nowNano-e.lastNano <= t.idleTTL {
			break
		}
		t.removeTail()
	}
}

// STUNRateLimiter enforces multi-tier (global, per-prefix, per-IP) token bucket
// rate limits with bounded memory and atomic check-before-consume semantics.
type STUNRateLimiter struct {
	exemptLoopback bool
	now            func() time.Time
	globalRate     float64
	globalBurst    float64
	sweepInterval  int64

	dropped atomic.Uint64

	mu             sync.Mutex
	hasBase        bool
	baseTime       time.Time
	lastSweepNano  int64
	globalTokens   float64
	globalLastNano int64
	ips            bucketTable[stunIPKey]
	prefixes       bucketTable[stunPrefixKey]
}

// NewSTUNRateLimiter constructs a STUNRateLimiter from cfg, filling any zero or
// negative numeric parameters with defaults from DefaultSTUNRateLimitConfig().
func NewSTUNRateLimiter(cfg STUNRateLimitConfig) *STUNRateLimiter {
	cfg = normalizeSTUNRateLimitConfig(cfg)
	return &STUNRateLimiter{
		exemptLoopback: cfg.ExemptLoopback,
		now:            cfg.Now,
		globalRate:     cfg.GlobalRate,
		globalBurst:    float64(cfg.GlobalBurst),
		sweepInterval:  stunLimiterSweepInterval.Nanoseconds(),
		globalTokens:   float64(cfg.GlobalBurst),
		ips:            newBucketTable[stunIPKey](cfg.PerIPRate, cfg.PerIPBurst, cfg.MaxTrackedIPs, stunLimiterIdleTTL),
		prefixes:       newBucketTable[stunPrefixKey](cfg.PerPrefixRate, cfg.PerPrefixBurst, cfg.MaxTrackedPrefixes, stunLimiterIdleTTL),
	}
}

// Allow reports whether a STUN request from addr should be served.
// A nil receiver always returns true. IPv4-in-IPv6 addresses are unmapped
// before lookup. All tiers are checked before consuming any token so a
// rejected source never drains shared prefix or global capacity.
func (l *STUNRateLimiter) Allow(addr netip.Addr) bool {
	if l == nil {
		return true
	}
	if !addr.IsValid() {
		l.dropped.Add(1)
		return false
	}
	addr = addr.Unmap()
	if addr.Zone() != "" {
		addr = addr.WithZone("")
	}
	if l.exemptLoopback && addr.IsLoopback() {
		return true
	}

	ipKey := stunIPKey(addr.As16())
	prefixKey := makeSTUNPrefixKey(addr)

	l.mu.Lock()
	now := l.now()
	if !l.hasBase {
		l.baseTime = now
		l.hasBase = true
	}
	nowNano := now.Sub(l.baseTime).Nanoseconds()

	if nowNano-l.lastSweepNano >= l.sweepInterval {
		l.ips.sweepIdle(nowNano)
		l.prefixes.sweepIdle(nowNano)
		l.lastSweepNano = nowNano
	}

	// Phase 1: check all tiers before consuming any token.
	globalTokens := refillTokens(l.globalTokens, l.globalLastNano, nowNano, l.globalRate, l.globalBurst)
	if globalTokens < 1.0 {
		l.globalTokens = globalTokens
		l.globalLastNano = nowNano
		l.mu.Unlock()
		l.dropped.Add(1)
		return false
	}

	prefixIdx, prefixTokens, prefixExists := l.prefixes.peek(prefixKey, nowNano)
	if prefixTokens < 1.0 {
		if prefixExists {
			l.prefixes.updateExisting(prefixIdx, prefixTokens, nowNano)
		}
		l.mu.Unlock()
		l.dropped.Add(1)
		return false
	}

	ipIdx, ipTokens, ipExists := l.ips.peek(ipKey, nowNano)
	if ipTokens < 1.0 {
		if ipExists {
			l.ips.updateExisting(ipIdx, ipTokens, nowNano)
		}
		l.mu.Unlock()
		l.dropped.Add(1)
		return false
	}

	// Phase 2: all tiers passed; consume one token from each tier atomically.
	l.globalTokens = globalTokens - 1.0
	l.globalLastNano = nowNano

	if prefixExists {
		l.prefixes.updateExisting(prefixIdx, prefixTokens-1.0, nowNano)
	} else {
		l.prefixes.insert(prefixKey, prefixTokens-1.0, nowNano)
	}

	if ipExists {
		l.ips.updateExisting(ipIdx, ipTokens-1.0, nowNano)
	} else {
		l.ips.insert(ipKey, ipTokens-1.0, nowNano)
	}

	l.mu.Unlock()
	return true
}

// AllowNetAddr extracts the source IP from a *net.UDPAddr and delegates to
// Allow. A nil receiver always returns true.
func (l *STUNRateLimiter) AllowNetAddr(addr net.Addr) bool {
	if l == nil {
		return true
	}
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok || udpAddr == nil {
		return l.Allow(netip.Addr{})
	}
	return l.Allow(udpAddr.AddrPort().Addr())
}

// Dropped returns the total number of requests rejected by the limiter.
func (l *STUNRateLimiter) Dropped() uint64 {
	if l == nil {
		return 0
	}
	return l.dropped.Load()
}

func (l *STUNRateLimiter) trackedCounts() (ips, prefixes int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.ips.index), len(l.prefixes.index)
}
