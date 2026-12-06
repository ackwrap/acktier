package mesh

import (
	"testing"

	"github.com/ackwrap/acktier/pkg/types"
)

func TestForwardCacheIsBoundedAndFollowsTopologySnapshots(t *testing.T) {
	self, preferred, backup, target := types.PublicKey{1}, types.PublicKey{2}, types.PublicKey{3}, types.PublicKey{4}
	router := NewRouter(self)
	direct := []types.PeerLink{{Target: preferred, RTTMillis: 5}, {Target: backup, RTTMillis: 15}}
	peers := []types.PeerNode{
		{NodeKey: preferred, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: target, RTTMillis: 5}}},
		{NodeKey: backup, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: target, RTTMillis: 15}}},
		{NodeKey: target, Online: true},
	}
	router.Recompute(direct, peers)
	before := router.current.Load()
	if rt, ok := router.LookupForward(target, preferred, types.PublicKey{}, MaxMeshHops); !ok || rt.NextHop != backup {
		t.Fatalf("expected available backup, got %+v", rt)
	}
	if rt, ok := router.LookupForward(target, types.PublicKey{}, preferred, MaxMeshHops); !ok || rt.NextHop != backup {
		t.Fatalf("reverse exclusion order did not reuse backup, got %+v", rt)
	}
	if _, ok := router.LookupForward(target, preferred, backup, MaxMeshHops); ok {
		t.Fatal("found a route through an excluded relay")
	}
	if len(before.forward.entries) != 2 {
		t.Fatal("expected one cached route and one cached miss")
	}
	for i := range maxForwardCacheEntries + 10 {
		router.LookupForward(target, preferred, types.PublicKey{byte(i), byte(i >> 8), 1}, MaxMeshHops)
	}
	if len(before.forward.entries) != maxForwardCacheEntries {
		t.Fatalf("cache grew to %d entries", len(before.forward.entries))
	}
	if _, ok := router.LookupForward(target, preferred, types.PublicKey{}, MaxMeshHops); !ok {
		t.Fatal("eviction should not change routing")
	}
	peers[1].Online = false
	router.Recompute(direct, peers)
	if _, ok := router.LookupForward(target, preferred, types.PublicKey{}, MaxMeshHops); ok {
		t.Fatal("new topology reused a cached route through the offline backup")
	}
}

func TestForwardCacheSeparatesRemainingHopBudgets(t *testing.T) {
	self, source, cheap := types.PublicKey{1}, types.PublicKey{2}, types.PublicKey{3}
	middle, backup, target := types.PublicKey{4}, types.PublicKey{5}, types.PublicKey{6}
	router := NewRouter(self)
	router.Recompute(
		[]types.PeerLink{{Target: source, RTTMillis: 2}, {Target: cheap, RTTMillis: 5}, {Target: backup, RTTMillis: 15}},
		[]types.PeerNode{
			{NodeKey: source, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: target, RTTMillis: 2}}},
			{NodeKey: cheap, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: middle, RTTMillis: 5}}},
			{NodeKey: middle, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: target, RTTMillis: 5}}},
			{NodeKey: backup, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: target, RTTMillis: 15}}},
			{NodeKey: target, Online: true},
		},
	)
	// The route through source is cheaper than either alternative, forcing
	// both successful routes and the miss to use the exclusion cache.
	for _, tt := range []struct {
		budget int
		next   types.PublicKey
		hops   int
	}{
		{3, cheap, 3},
		{1, types.PublicKey{}, 0},
		{2, backup, 2},
		{3, cheap, 3},
		{2, backup, 2},
		{1, types.PublicKey{}, 0},
	} {
		rt, ok := router.LookupForward(target, source, types.PublicKey{}, tt.budget)
		if ok != (tt.hops != 0) || rt.NextHop != tt.next || len(rt.Hops) != tt.hops {
			t.Fatalf("budget %d: got %+v (ok=%v), want %d hops via %v", tt.budget, rt, ok, tt.hops, tt.next)
		}
	}
	if got := len(router.current.Load().forward.entries); got != 3 {
		t.Fatalf("got %d entries, want one per hop budget", got)
	}
}
