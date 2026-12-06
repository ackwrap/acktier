package nat

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestSTUNPoolDeterministicAndDistinctProviders(t *testing.T) {
	if len(DefaultPublicSTUNServers) < 8 {
		t.Fatalf("expected at least 8 default public STUN servers, got %d", len(DefaultPublicSTUNServers))
	}

	day1 := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)
	day1Later := day1.Add(6 * time.Hour)
	day2 := day1.Add(24 * time.Hour)

	p1 := NewSTUNPool([]byte("node-pubkey-alpha"), nil)
	p2 := NewSTUNPool([]byte("node-pubkey-alpha"), nil)

	pairA := p1.SelectPair(day1)
	pairB := p2.SelectPair(day1Later)
	if pairA != pairB {
		t.Fatalf("expected identical pair for same seed and UTC day: %v vs %v", pairA, pairB)
	}
	if pairA[0] == "" || pairA[1] == "" {
		t.Fatalf("expected 2 non-empty servers, got %v", pairA)
	}
	if providerKey(pairA[0]) == providerKey(pairA[1]) {
		t.Fatalf("expected distinct providers, got %v (%s)", pairA, providerKey(pairA[0]))
	}

	// Healthy domestic primaries rotate across clients and UTC days.
	primaries := make(map[string]struct{})
	rotatedAcrossDay := false
	for i := range 200 {
		seed := []byte(fmt.Sprintf("node-seed-%03d", i))
		pool := NewSTUNPool(seed, nil)
		pair := pool.SelectPair(day1)
		for _, server := range pair {
			if !slices.Contains(preferredPublicSTUNServers, server) {
				t.Fatalf("seed %d selected a global fallback with healthy domestic servers: %v", i, pair)
			}
		}
		if pair[0] == "" || pair[1] == "" {
			t.Fatalf("seed %d returned incomplete pair %v", i, pair)
		}
		if providerKey(pair[0]) == providerKey(pair[1]) {
			t.Fatalf("seed %d paired same provider: %v", i, pair)
		}
		if splitSTUNHost(pair[0]) == splitSTUNHost(pair[1]) {
			t.Fatalf("seed %d paired same host: %v", i, pair)
		}
		primaries[pair[0]] = struct{}{}
		if pool.SelectPair(day2) != pair {
			rotatedAcrossDay = true
		}
	}
	if len(primaries) < 4 {
		t.Fatalf("expected load spread across providers, only saw %d unique primaries", len(primaries))
	}
	if !rotatedAcrossDay {
		t.Fatal("expected pair selection to rotate across UTC days")
	}
}

func TestSTUNPoolCircuitBreakerFailoverAndRecovery(t *testing.T) {
	servers := []string{
		"stun.alpha.example:3478",
		"stun.beta.example:3478",
		"stun.gamma.example:3478",
	}
	pool := NewSTUNPool([]byte("cb-seed"), servers)
	t0 := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	initial := pool.SelectPair(t0)
	primary := initial[0]
	if primary == "" || initial[1] == "" {
		t.Fatalf("expected full initial pair, got %v", initial)
	}

	// Single failure must NOT cool down the server.
	pool.RecordFailure(primary, t0)
	if pool.InCooldown(primary, t0) {
		t.Fatalf("single failure should not enter cooldown")
	}
	if got := pool.SelectPair(t0); got[0] != primary {
		t.Fatalf("expected primary %s unchanged after 1 failure, got %v", primary, got)
	}

	// 2nd consecutive failure enters 2m cooldown and fails over to the next healthy server.
	pool.RecordFailure(primary, t0)
	if !pool.InCooldown(primary, t0.Add(time.Minute)) {
		t.Fatalf("expected %s in 2m cooldown after 2nd failure", primary)
	}
	if pool.InCooldown(primary, t0.Add(2*time.Minute)) {
		t.Fatalf("expected %s cooldown to expire at 2m", primary)
	}
	failedOver := pool.SelectPair(t0.Add(30 * time.Second))
	if failedOver[0] == primary || failedOver[1] == primary {
		t.Fatalf("cooled-down server %s should not be selected: %v", primary, failedOver)
	}
	if failedOver[0] == "" || failedOver[1] == "" {
		t.Fatalf("expected 2 remaining healthy servers, got %v", failedOver)
	}

	// Exponential backoff: 3rd -> 10m, 4th -> 30m, 5th -> 2h, 6th -> 2h (capped).
	t1 := t0.Add(2 * time.Minute)
	pool.RecordFailure(primary, t1)
	if !pool.InCooldown(primary, t1.Add(9*time.Minute)) || pool.InCooldown(primary, t1.Add(10*time.Minute)) {
		t.Fatalf("expected 10m backoff on 3rd consecutive failure")
	}

	t2 := t1.Add(10 * time.Minute)
	pool.RecordFailure(primary, t2)
	if !pool.InCooldown(primary, t2.Add(29*time.Minute)) || pool.InCooldown(primary, t2.Add(30*time.Minute)) {
		t.Fatalf("expected 30m backoff on 4th consecutive failure")
	}

	t3 := t2.Add(30 * time.Minute)
	pool.RecordFailure(primary, t3)
	if !pool.InCooldown(primary, t3.Add(119*time.Minute)) || pool.InCooldown(primary, t3.Add(2*time.Hour)) {
		t.Fatalf("expected 2h backoff on 5th consecutive failure")
	}

	t4 := t3.Add(2 * time.Hour)
	pool.RecordFailure(primary, t4)
	if !pool.InCooldown(primary, t4.Add(119*time.Minute)) || pool.InCooldown(primary, t4.Add(2*time.Hour)) {
		t.Fatalf("expected 2h max backoff cap on 6th consecutive failure")
	}

	// Recovery: after cooldown expires (or on RecordSuccess), server returns to active selection.
	pool.RecordSuccess(primary, t4.Add(2*time.Hour))
	if pool.InCooldown(primary, t4.Add(2*time.Hour)) {
		t.Fatalf("expected cooldown cleared after RecordSuccess")
	}
	if recovered := pool.SelectPair(t0); recovered[0] != primary {
		t.Fatalf("expected %s restored as primary after RecordSuccess, got %v", primary, recovered)
	}
}

func TestSTUNPoolAllInCooldownPicksSoonestExpiring(t *testing.T) {
	servers := []string{
		"stun.one.example:3478",
		"stun.two.example:3478",
		"stun.three.example:3478",
	}
	pool := NewSTUNPool([]byte("deadlock-seed"), servers)
	t0 := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	// Put all three in cooldown with staggered expiry times:
	// two expires earliest (t0+2m), one next (t0+2m30s), three latest (t0+3m).
	pool.RecordFailure("stun.two.example:3478", t0)
	pool.RecordFailure("stun.two.example:3478", t0)

	pool.RecordFailure("stun.one.example:3478", t0.Add(30*time.Second))
	pool.RecordFailure("stun.one.example:3478", t0.Add(30*time.Second))

	pool.RecordFailure("stun.three.example:3478", t0.Add(time.Minute))
	pool.RecordFailure("stun.three.example:3478", t0.Add(time.Minute))

	pair := pool.SelectPair(t0.Add(70 * time.Second))
	if pair != [2]string{} {
		t.Fatalf("unexpected selection before cooldown expired: %v", pair)
	}
	if pair = pool.SelectPair(t0.Add(2 * time.Minute)); pair != [2]string{"stun.two.example:3478", ""} {
		t.Fatalf("expected soonest-expiring server stun.two.example:3478, got %v", pair)
	}
}

func TestDefaultSTUNPoolFillsVacanciesThenReturnsToDomesticServers(t *testing.T) {
	now := time.Now()
	pool := NewSTUNPool(nil, nil)
	for _, addr := range preferredPublicSTUNServers[1:] {
		pool.RecordFailure(addr, now)
		pool.RecordFailure(addr, now)
	}
	pair := pool.SelectPair(now)
	if pair[0] != preferredPublicSTUNServers[0] || pair[1] == "" || slices.Contains(preferredPublicSTUNServers, pair[1]) {
		t.Fatalf("expected one domestic server and one global fallback, got %v", pair)
	}
	pool.RecordFailure(pair[0], now)
	pool.RecordFailure(pair[0], now)
	for _, addr := range pool.SelectPair(now) {
		if addr == "" || slices.Contains(preferredPublicSTUNServers, addr) {
			t.Fatalf("expected global fallback, got %q", addr)
		}
	}
	for _, addr := range pool.SelectPair(now.Add(2 * time.Minute)) {
		if !slices.Contains(preferredPublicSTUNServers, addr) {
			t.Fatalf("did not resume domestic probes: %q", addr)
		}
	}
}
