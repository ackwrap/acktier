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
	if rt, ok := router.LookupForward(target, preferred, types.PublicKey{}); !ok || rt.NextHop != backup {
		t.Fatalf("expected available backup, got %+v", rt)
	}
	if rt, ok := router.LookupForward(target, types.PublicKey{}, preferred); !ok || rt.NextHop != backup {
		t.Fatalf("reverse exclusion order did not reuse backup, got %+v", rt)
	}
	if _, ok := router.LookupForward(target, preferred, backup); ok {
		t.Fatal("found a route through an excluded relay")
	}
	if len(before.forward.entries) != 2 {
		t.Fatal("expected one cached route and one cached miss")
	}
	for i := range maxForwardCacheEntries + 10 {
		router.LookupForward(target, preferred, types.PublicKey{byte(i), byte(i >> 8), 1})
	}
	if len(before.forward.entries) != maxForwardCacheEntries {
		t.Fatalf("cache grew to %d entries", len(before.forward.entries))
	}
	if _, ok := router.LookupForward(target, preferred, types.PublicKey{}); !ok {
		t.Fatal("eviction should not change routing")
	}
	peers[1].Online = false
	router.Recompute(direct, peers)
	if _, ok := router.LookupForward(target, preferred, types.PublicKey{}); ok {
		t.Fatal("new topology reused a cached route through the offline backup")
	}
}
