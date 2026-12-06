package relay

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func assertTableIntegrity[K comparable](t *testing.T, name string, tbl *bucketTable[K]) {
	t.Helper()
	if len(tbl.index) > tbl.maxEntries {
		t.Fatalf("%s: len(index)=%d exceeds maxEntries=%d", name, len(tbl.index), tbl.maxEntries)
	}
	if len(tbl.entries) > tbl.maxEntries {
		t.Fatalf("%s: len(entries)=%d exceeds maxEntries=%d", name, len(tbl.entries), tbl.maxEntries)
	}
	if len(tbl.index)+len(tbl.free) != len(tbl.entries) {
		t.Fatalf("%s: len(index)=%d + len(free)=%d != len(entries)=%d", name, len(tbl.index), len(tbl.free), len(tbl.entries))
	}
	if len(tbl.index) == 0 {
		if tbl.head != noBucketIdx || tbl.tail != noBucketIdx {
			t.Fatalf("%s: empty table has head=%d tail=%d", name, tbl.head, tbl.tail)
		}
		return
	}
	seen := 0
	prev := noBucketIdx
	for cur := tbl.head; cur != noBucketIdx; {
		e := tbl.entries[cur]
		if e.prev != prev {
			t.Fatalf("%s: broken prev link at idx=%d: got %d want %d", name, cur, e.prev, prev)
		}
		if mapped, ok := tbl.index[e.key]; !ok || mapped != cur {
			t.Fatalf("%s: entry idx=%d missing or mismatched in index", name, cur)
		}
		seen++
		if seen > len(tbl.index) {
			t.Fatalf("%s: cycle detected in LRU list", name)
		}
		prev = cur
		cur = e.next
	}
	if prev != tbl.tail {
		t.Fatalf("%s: tail mismatch: got %d want %d", name, tbl.tail, prev)
	}
	if seen != len(tbl.index) {
		t.Fatalf("%s: list count=%d != len(index)=%d", name, seen, len(tbl.index))
	}
}

func TestSTUNRateLimiterPerIPBurstAndRefill(t *testing.T) {
	clock := newFakeClock()
	cfg := DefaultSTUNRateLimitConfig()
	cfg.PerIPRate = 2.0
	cfg.PerIPBurst = 4
	cfg.Now = clock.Now
	l := NewSTUNRateLimiter(cfg)

	ip := netip.MustParseAddr("198.51.100.10")
	mappedIP := netip.MustParseAddr("::ffff:198.51.100.10")

	// Consume the full burst of 4 across both IPv4 and IPv4-in-IPv6 forms.
	for i := 0; i < 2; i++ {
		if !l.Allow(ip) {
			t.Fatalf("request %d unexpectedly denied", i)
		}
	}
	for i := 2; i < 4; i++ {
		if !l.Allow(mappedIP) {
			t.Fatalf("mapped IPv4 request %d unexpectedly denied", i)
		}
	}
	if l.Allow(ip) {
		t.Fatal("request after burst exhaustion should be denied")
	}
	if l.Allow(mappedIP) {
		t.Fatal("mapped IPv4 request after burst exhaustion should be denied")
	}
	if got := l.Dropped(); got != 2 {
		t.Fatalf("Dropped() = %d, want 2", got)
	}

	// Advancing 250ms refills 0.5 tokens (< 1.0): still denied.
	clock.Advance(250 * time.Millisecond)
	if l.Allow(ip) {
		t.Fatal("request with 0.5 tokens should be denied")
	}

	// Advancing another 250ms reaches 1.0 token: allowed once, then denied.
	clock.Advance(250 * time.Millisecond)
	if !l.Allow(ip) {
		t.Fatal("request after 500ms refill should be allowed")
	}
	if l.Allow(ip) {
		t.Fatal("second request after single-token refill should be denied")
	}

	// Long idle time caps tokens at PerIPBurst (4).
	clock.Advance(10 * time.Second)
	for i := 0; i < 4; i++ {
		if !l.Allow(ip) {
			t.Fatalf("post-refill burst request %d unexpectedly denied", i)
		}
	}
	if l.Allow(ip) {
		t.Fatal("tokens should cap at PerIPBurst")
	}
}

func TestSTUNRateLimiterNilAndNetAddrHandling(t *testing.T) {
	var nilLimiter *STUNRateLimiter
	if !nilLimiter.Allow(netip.MustParseAddr("198.51.100.1")) {
		t.Fatal("nil limiter Allow should return true")
	}
	if !nilLimiter.AllowNetAddr(net.UDPAddrFromAddrPort(netip.MustParseAddrPort("198.51.100.1:3478"))) {
		t.Fatal("nil limiter AllowNetAddr should return true")
	}
	if nilLimiter.Dropped() != 0 {
		t.Fatal("nil limiter Dropped should return 0")
	}

	clock := newFakeClock()
	cfg := DefaultSTUNRateLimitConfig()
	cfg.PerIPBurst = 2
	cfg.Now = clock.Now
	l := NewSTUNRateLimiter(cfg)

	udpAddr := &net.UDPAddr{IP: net.ParseIP("203.0.113.5"), Port: 54321}
	if !l.AllowNetAddr(udpAddr) || !l.AllowNetAddr(udpAddr) {
		t.Fatal("initial UDPAddr requests should be allowed")
	}
	if l.AllowNetAddr(udpAddr) {
		t.Fatal("third UDPAddr request should be denied")
	}

	// Invalid / non-UDP addresses fail closed and increment Dropped.
	if l.Allow(netip.Addr{}) {
		t.Fatal("invalid netip.Addr should be denied")
	}
	if l.AllowNetAddr(nil) {
		t.Fatal("nil net.Addr should be denied")
	}
	if l.AllowNetAddr((*net.UDPAddr)(nil)) {
		t.Fatal("typed-nil *net.UDPAddr should be denied")
	}
	if l.AllowNetAddr(&net.TCPAddr{IP: net.ParseIP("203.0.113.5"), Port: 80}) {
		t.Fatal("non-UDP net.Addr should be denied")
	}
	if got := l.Dropped(); got != 5 {
		t.Fatalf("Dropped() = %d, want 5", got)
	}
}

func TestSTUNRateLimiterPrefixAggregationIPv4AndIPv6(t *testing.T) {
	t.Run("IPv4_/24", func(t *testing.T) {
		clock := newFakeClock()
		cfg := DefaultSTUNRateLimitConfig()
		cfg.PerIPRate = 100
		cfg.PerIPBurst = 10
		cfg.PerPrefixRate = 4
		cfg.PerPrefixBurst = 12
		cfg.GlobalRate = 10000
		cfg.GlobalBurst = 1000
		cfg.Now = clock.Now
		l := NewSTUNRateLimiter(cfg)

		// 6 distinct IPs in 198.51.100.0/24 sending 2 requests each = 12 (prefix burst).
		for host := 1; host <= 6; host++ {
			ip := netip.AddrFrom4([4]byte{198, 51, 100, byte(host)})
			for j := 0; j < 2; j++ {
				if !l.Allow(ip) {
					t.Fatalf("host %s req %d unexpectedly denied", ip, j)
				}
			}
		}

		// A fresh 7th IP in the same /24 must be blocked by the exhausted /24 prefix.
		freshSamePrefix := netip.MustParseAddr("198.51.100.99")
		if l.Allow(freshSamePrefix) {
			t.Fatal("request in exhausted /24 should be denied")
		}

		// An IP in an adjacent /24 must still be allowed.
		otherPrefix := netip.MustParseAddr("198.51.101.1")
		if !l.Allow(otherPrefix) {
			t.Fatal("request in different /24 should be allowed")
		}

		// Advancing 250ms at PerPrefixRate=4 refills 1 token for the /24.
		clock.Advance(250 * time.Millisecond)
		if !l.Allow(freshSamePrefix) {
			t.Fatal("request after /24 refill should be allowed")
		}
		if l.Allow(freshSamePrefix) {
			t.Fatal("second request after single /24 token refill should be denied")
		}
	})

	t.Run("IPv6_/56", func(t *testing.T) {
		clock := newFakeClock()
		cfg := DefaultSTUNRateLimitConfig()
		cfg.PerIPRate = 100
		cfg.PerIPBurst = 10
		cfg.PerPrefixRate = 2
		cfg.PerPrefixBurst = 6
		cfg.GlobalRate = 10000
		cfg.GlobalBurst = 1000
		cfg.Now = clock.Now
		l := NewSTUNRateLimiter(cfg)

		// Three distinct /64 subnets inside the same /56 (2001:db8:1234:5600::/56).
		ips := []netip.Addr{
			netip.MustParseAddr("2001:db8:1234:5600::1"),
			netip.MustParseAddr("2001:db8:1234:5678::2"),
			netip.MustParseAddr("2001:db8:1234:56ff:abcd::3"),
		}
		for _, ip := range ips {
			for j := 0; j < 2; j++ {
				if !l.Allow(ip) {
					t.Fatalf("IPv6 %s req %d unexpectedly denied", ip, j)
				}
			}
		}

		// Another IP in the same /56 is now blocked.
		same56 := netip.MustParseAddr("2001:db8:1234:56aa::9")
		if l.Allow(same56) {
			t.Fatal("request in exhausted IPv6 /56 should be denied")
		}

		// Adjacent /56 (byte 6 differs: 0x57 vs 0x56) is unaffected.
		other56 := netip.MustParseAddr("2001:db8:1234:5700::1")
		if !l.Allow(other56) {
			t.Fatal("request in adjacent IPv6 /56 should be allowed")
		}

		// Refill 1 token after 500ms at rate 2/s.
		clock.Advance(500 * time.Millisecond)
		if !l.Allow(same56) {
			t.Fatal("request after IPv6 /56 refill should be allowed")
		}
		if l.Allow(same56) {
			t.Fatal("second request after single /56 token refill should be denied")
		}
	})
}

func TestSTUNRateLimiterRejectedIPDoesNotStarveNeighbors(t *testing.T) {
	clock := newFakeClock()
	cfg := DefaultSTUNRateLimitConfig()
	cfg.PerIPRate = 1
	cfg.PerIPBurst = 4
	cfg.PerPrefixRate = 10
	cfg.PerPrefixBurst = 16
	cfg.GlobalRate = 100
	cfg.GlobalBurst = 24
	cfg.Now = clock.Now
	l := NewSTUNRateLimiter(cfg)

	abuser := netip.MustParseAddr("198.51.100.1")
	for i := 0; i < 4; i++ {
		if !l.Allow(abuser) {
			t.Fatalf("abuser initial req %d should pass", i)
		}
	}

	// Flood 500 rejected packets from the abusive IP. None of these may consume
	// tokens from the shared /24 prefix bucket or the global bucket.
	for i := 0; i < 500; i++ {
		if l.Allow(abuser) {
			t.Fatalf("abuser flood req %d should be denied", i)
		}
	}
	if got := l.Dropped(); got != 500 {
		t.Fatalf("Dropped() = %d, want 500", got)
	}

	// Three innocent neighbors in the same /24 should receive the full remaining
	// prefix budget (16 - 4 = 12 requests: 4 each).
	for host := byte(2); host <= 4; host++ {
		neighbor := netip.AddrFrom4([4]byte{198, 51, 100, host})
		for j := 0; j < 4; j++ {
			if !l.Allow(neighbor) {
				t.Fatalf("innocent neighbor %s req %d was starved by abuser", neighbor, j)
			}
		}
	}

	// Now 198.51.100.0/24 is exhausted (16/16). Flood 200 requests from fresh IPs
	// in that /24; they must be rejected WITHOUT draining the global bucket!
	for host := byte(10); host < 210; host++ {
		ip := netip.AddrFrom4([4]byte{198, 51, 100, host})
		if l.Allow(ip) {
			t.Fatalf("prefix-exhausted IP %s should be denied", ip)
		}
	}

	// Other prefixes should still have the full remaining global budget (24 - 16 = 8).
	for netIdx := byte(1); netIdx <= 8; netIdx++ {
		outsider := netip.AddrFrom4([4]byte{203, 0, netIdx, 1})
		if !l.Allow(outsider) {
			t.Fatalf("outsider %s was starved by rejected prefix flood", outsider)
		}
	}
	// Global bucket is now truly exhausted (24/24).
	if l.Allow(netip.MustParseAddr("203.0.99.1")) {
		t.Fatal("request after global budget exhaustion should be denied")
	}
}

func TestSTUNRateLimiterGlobalLimit(t *testing.T) {
	clock := newFakeClock()
	cfg := DefaultSTUNRateLimitConfig()
	cfg.PerIPRate = 100
	cfg.PerIPBurst = 100
	cfg.PerPrefixRate = 100
	cfg.PerPrefixBurst = 100
	cfg.GlobalRate = 10
	cfg.GlobalBurst = 25
	cfg.Now = clock.Now
	l := NewSTUNRateLimiter(cfg)

	// Spread across 25 distinct /24s so only the global bucket limits traffic.
	for i := 0; i < 25; i++ {
		ip := netip.AddrFrom4([4]byte{10, byte(i / 256), byte(i % 256), 1})
		if !l.Allow(ip) {
			t.Fatalf("global burst req %d unexpectedly denied", i)
		}
	}
	for i := 25; i < 35; i++ {
		ip := netip.AddrFrom4([4]byte{10, byte(i / 256), byte(i % 256), 1})
		if l.Allow(ip) {
			t.Fatalf("req %d beyond global burst should be denied", i)
		}
	}
	if got := l.Dropped(); got != 10 {
		t.Fatalf("Dropped() = %d, want 10", got)
	}

	// Advancing 300ms at GlobalRate=10 refills 3 tokens.
	clock.Advance(300 * time.Millisecond)
	for i := 0; i < 3; i++ {
		ip := netip.AddrFrom4([4]byte{11, 0, byte(i), 1})
		if !l.Allow(ip) {
			t.Fatalf("refilled global req %d unexpectedly denied", i)
		}
	}
	if l.Allow(netip.MustParseAddr("11.0.99.1")) {
		t.Fatal("4th request after 3-token global refill should be denied")
	}
}

func TestSTUNRateLimiterBoundedMemoryAndEviction(t *testing.T) {
	clock := newFakeClock()
	cfg := DefaultSTUNRateLimitConfig()
	cfg.PerIPBurst = 4
	cfg.PerPrefixBurst = 16
	cfg.GlobalRate = 1e6
	cfg.GlobalBurst = 100000
	cfg.MaxTrackedIPs = 128
	cfg.MaxTrackedPrefixes = 64
	cfg.Now = clock.Now
	l := NewSTUNRateLimiter(cfg)

	// Simulate spoofed-IP flood from 2,000 unique IPs across 250 unique /24s.
	for i := 0; i < 2000; i++ {
		ip := netip.AddrFrom4([4]byte{192, byte(i / 250), byte(i % 250), byte(i%254 + 1)})
		if !l.Allow(ip) {
			t.Fatalf("spoofed IP %d (%s) unexpectedly denied under high global burst", i, ip)
		}
		if i%250 == 249 {
			ips, prefixes := l.trackedCounts()
			if ips > cfg.MaxTrackedIPs {
				t.Fatalf("tracked IPs = %d exceeds cap %d", ips, cfg.MaxTrackedIPs)
			}
			if prefixes > cfg.MaxTrackedPrefixes {
				t.Fatalf("tracked prefixes = %d exceeds cap %d", prefixes, cfg.MaxTrackedPrefixes)
			}
		}
	}

	l.mu.Lock()
	assertTableIntegrity(t, "ips", &l.ips)
	assertTableIntegrity(t, "prefixes", &l.prefixes)
	l.mu.Unlock()

	ips, prefixes := l.trackedCounts()
	if ips != cfg.MaxTrackedIPs {
		t.Fatalf("tracked IPs = %d, want capped at %d", ips, cfg.MaxTrackedIPs)
	}
	if prefixes != cfg.MaxTrackedPrefixes {
		t.Fatalf("tracked prefixes = %d, want capped at %d", prefixes, cfg.MaxTrackedPrefixes)
	}

	// Advance past idle TTL (2m) and trigger a periodic sweep with one fresh IP.
	clock.Advance(3 * time.Minute)
	if !l.Allow(netip.MustParseAddr("198.51.100.1")) {
		t.Fatal("fresh request after idle TTL should be allowed")
	}

	l.mu.Lock()
	assertTableIntegrity(t, "ips-after-sweep", &l.ips)
	assertTableIntegrity(t, "prefixes-after-sweep", &l.prefixes)
	l.mu.Unlock()

	ips, prefixes = l.trackedCounts()
	if ips != 1 || prefixes != 1 {
		t.Fatalf("after idle sweep got ips=%d prefixes=%d, want 1, 1", ips, prefixes)
	}
}

func TestSTUNRateLimiterLoopbackExemption(t *testing.T) {
	clock := newFakeClock()

	t.Run("ExemptLoopbackTrue", func(t *testing.T) {
		cfg := DefaultSTUNRateLimitConfig()
		cfg.PerIPBurst = 2
		cfg.PerPrefixBurst = 2
		cfg.GlobalBurst = 2
		cfg.Now = clock.Now
		if !cfg.ExemptLoopback {
			t.Fatal("DefaultSTUNRateLimitConfig().ExemptLoopback should default to true")
		}
		l := NewSTUNRateLimiter(cfg)

		loopbacks := []netip.Addr{
			netip.MustParseAddr("127.0.0.1"),
			netip.MustParseAddr("127.0.1.5"),
			netip.MustParseAddr("::1"),
			netip.MustParseAddr("::ffff:127.0.0.1"),
		}
		for _, ip := range loopbacks {
			for i := 0; i < 100; i++ {
				if !l.Allow(ip) {
					t.Fatalf("loopback %s req %d should bypass rate limit", ip, i)
				}
			}
		}
		udpLoopback := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:41920"))
		for i := 0; i < 50; i++ {
			if !l.AllowNetAddr(udpLoopback) {
				t.Fatalf("loopback UDPAddr req %d should bypass rate limit", i)
			}
		}
		if got := l.Dropped(); got != 0 {
			t.Fatalf("Dropped() = %d, want 0", got)
		}
		ips, prefixes := l.trackedCounts()
		if ips != 0 || prefixes != 0 {
			t.Fatalf("loopback traffic should not populate tables: ips=%d prefixes=%d", ips, prefixes)
		}
	})

	t.Run("ExemptLoopbackFalse", func(t *testing.T) {
		cfg := DefaultSTUNRateLimitConfig()
		cfg.PerIPBurst = 3
		cfg.PerPrefixBurst = 10
		cfg.GlobalBurst = 10
		cfg.ExemptLoopback = false
		cfg.Now = clock.Now
		l := NewSTUNRateLimiter(cfg)

		v4 := netip.MustParseAddr("127.0.0.1")
		for i := 0; i < 3; i++ {
			if !l.Allow(v4) {
				t.Fatalf("v4 loopback req %d should pass within burst", i)
			}
		}
		if l.Allow(v4) {
			t.Fatal("v4 loopback req beyond burst should be denied when ExemptLoopback=false")
		}

		v6 := netip.MustParseAddr("::1")
		for i := 0; i < 3; i++ {
			if !l.Allow(v6) {
				t.Fatalf("v6 loopback req %d should pass within burst", i)
			}
		}
		if l.Allow(v6) {
			t.Fatal("v6 loopback req beyond burst should be denied when ExemptLoopback=false")
		}
		if got := l.Dropped(); got != 2 {
			t.Fatalf("Dropped() = %d, want 2", got)
		}
	})
}

func TestSTUNRateLimiterConcurrentStress(t *testing.T) {
	clock := newFakeClock()
	cfg := DefaultSTUNRateLimitConfig()
	cfg.PerIPRate = 10
	cfg.PerIPBurst = 8
	cfg.PerPrefixRate = 50
	cfg.PerPrefixBurst = 32
	cfg.GlobalRate = 500
	cfg.GlobalBurst = 256
	cfg.MaxTrackedIPs = 128
	cfg.MaxTrackedPrefixes = 64
	cfg.ExemptLoopback = false
	cfg.Now = clock.Now
	l := NewSTUNRateLimiter(cfg)

	const (
		workers       = 16
		reqsPerWorker = 400
	)
	var (
		allowed atomic.Uint64
		denied  atomic.Uint64
		wg      sync.WaitGroup
	)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < reqsPerWorker; i++ {
				if id == 0 && i == reqsPerWorker/2 {
					// Trigger concurrent idle sweep mid-stress.
					clock.Advance(3 * time.Minute)
				} else if i%64 == 0 {
					clock.Advance(time.Millisecond)
				}
				var ok bool
				switch i % 4 {
				case 0:
					// Shared hotspot IP
					ok = l.Allow(netip.MustParseAddr("198.51.100.1"))
				case 1:
					// Spoofed unique IPv4s exceeding MaxTrackedIPs
					ip := netip.AddrFrom4([4]byte{192, byte(id), byte(i / 4), byte(i%254 + 1)})
					ok = l.Allow(ip)
				case 2:
					// IPv6 traffic across shared /56s
					ip := netip.MustParseAddr(fmt.Sprintf("2001:db8:1234:56%02x::%x", id%4, i+1))
					ok = l.Allow(ip)
				case 3:
					// *net.UDPAddr path
					addr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(
						netip.AddrFrom4([4]byte{203, 0, byte(id % 8), byte(i%32 + 1)}),
						3478,
					))
					ok = l.AllowNetAddr(addr)
				}
				if ok {
					allowed.Add(1)
				} else {
					denied.Add(1)
				}
				_ = l.Dropped()
			}
		}(w)
	}

	wg.Wait()

	total := uint64(workers * reqsPerWorker)
	if allowed.Load()+denied.Load() != total {
		t.Fatalf("allowed(%d) + denied(%d) != total(%d)", allowed.Load(), denied.Load(), total)
	}
	if l.Dropped() != denied.Load() {
		t.Fatalf("Dropped()=%d != denied=%d", l.Dropped(), denied.Load())
	}
	if allowed.Load() == 0 || denied.Load() == 0 {
		t.Fatalf("expected mix of allowed (%d) and denied (%d) under stress", allowed.Load(), denied.Load())
	}

	l.mu.Lock()
	assertTableIntegrity(t, "ips-stress", &l.ips)
	assertTableIntegrity(t, "prefixes-stress", &l.prefixes)
	l.mu.Unlock()

	ips, prefixes := l.trackedCounts()
	if ips > cfg.MaxTrackedIPs {
		t.Fatalf("tracked IPs = %d exceeds cap %d", ips, cfg.MaxTrackedIPs)
	}
	if prefixes > cfg.MaxTrackedPrefixes {
		t.Fatalf("tracked prefixes = %d exceeds cap %d", prefixes, cfg.MaxTrackedPrefixes)
	}
}

func TestSTUNRateLimiterZeroAllocsSteadyState(t *testing.T) {
	clock := newFakeClock()
	cfg := DefaultSTUNRateLimitConfig()
	cfg.GlobalRate = 1e9
	cfg.GlobalBurst = 1e9
	cfg.PerPrefixRate = 1e9
	cfg.PerPrefixBurst = 1e9
	cfg.PerIPRate = 1e9
	cfg.PerIPBurst = 1e9
	cfg.Now = clock.Now
	l := NewSTUNRateLimiter(cfg)

	ip := netip.MustParseAddr("198.51.100.42")
	udpAddr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 3478))

	// Warm up tables.
	if !l.Allow(ip) || !l.AllowNetAddr(udpAddr) {
		t.Fatal("warmup requests should succeed")
	}

	if allocs := testing.AllocsPerRun(1000, func() {
		if !l.Allow(ip) {
			t.Fatal("unexpected deny")
		}
	}); allocs != 0 {
		t.Fatalf("Allow steady-state allocs = %v, want 0", allocs)
	}

	if allocs := testing.AllocsPerRun(1000, func() {
		if !l.AllowNetAddr(udpAddr) {
			t.Fatal("unexpected deny")
		}
	}); allocs != 0 {
		t.Fatalf("AllowNetAddr steady-state allocs = %v, want 0", allocs)
	}
}
