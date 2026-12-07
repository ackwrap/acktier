package mesh_test

import (
	"slices"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/mesh"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestPinnedRelayCanReachDestinationOverMultipleHops(t *testing.T) {
	self, first, second, destination := types.PublicKey{1}, types.PublicKey{2}, types.PublicKey{3}, types.PublicKey{4}
	router := mesh.NewRouter(self)
	links := []types.PeerLink{{Target: first, RTTMillis: 7}, {Target: destination, RTTMillis: 1}}
	peers := []types.PeerNode{
		{NodeKey: first, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: second, RTTMillis: 4, Proto: types.ProtoTCP}}},
		{NodeKey: second, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: destination, RTTMillis: 3, Proto: types.ProtoHY2}}},
		{NodeKey: destination, Online: true},
	}
	pins := map[types.PublicKey]types.PublicKey{destination: first}
	router.RecomputeWithPins(links, peers, pins)
	if route, ok := router.Lookup(destination); !ok || route.NextHop != destination {
		t.Fatalf("automatic route = %+v, want direct", route)
	}
	if route, ok := router.LookupVia(destination, first); !ok ||
		!slices.Equal(route.Hops, []types.PublicKey{first, second, destination}) {
		t.Fatalf("pinned route = %+v, want both relays", route)
	}
	if router.LinkProtocol(first, second) != types.ProtoTCP || router.LinkProtocol(second, first) != "" {
		t.Fatal("hop protocol must be reported in the selected direction")
	}
	peers[0].CanRelay = false
	router.RecomputeWithPins(links, peers, pins)
	if _, ok := router.LookupVia(destination, first); ok {
		t.Fatal("a peer that disabled relaying still provided a pinned route")
	}
}

func TestSleepingRelayHintIsNotAForwardingRoute(t *testing.T) {
	self, relay, leaf, target := types.PublicKey{1}, types.PublicKey{2}, types.PublicKey{3}, types.PublicKey{4}
	r := mesh.NewRouter(self)
	downstream := []types.PeerLink{{Target: target, RTTMillis: 5}}
	peers := []types.PeerNode{
		{NodeKey: relay, Online: true, CanRelay: true, Links: downstream},
		{NodeKey: leaf, Online: true, Links: downstream},
		{NodeKey: target, Online: true},
	}
	sleeping := []types.PeerLink{{Target: leaf, RTTMillis: 1}, {Target: relay, RTTMillis: 8}}
	r.RecomputeWithSleepingRelays(nil, sleeping, peers, nil)
	if got, ok := r.SleepingRelay(target); !ok || got != relay {
		t.Fatalf("expected the eligible relay, got %v", got)
	}
	if _, ok := r.LookupRelay(target); ok {
		t.Fatal("sleeping hop was eligible for forwarding")
	}
	peers[0].Links = []types.PeerLink{}
	r.RecomputeWithSleepingRelays(nil, sleeping, peers, nil)
	if _, ok := r.SleepingRelay(target); ok {
		t.Fatal("withdrawn downstream edge still prompts wakeups")
	}
}

func TestDijkstraMultiHopAndCanRelayEnforcement(t *testing.T) {
	kSelf := types.PublicKey{1}
	kR1 := types.PublicKey{2}      // CanRelay = true
	kR2 := types.PublicKey{3}      // CanRelay = true
	kNoRelay := types.PublicKey{4} // CanRelay = false!
	kTarget := types.PublicKey{5}

	r := mesh.NewRouter(kSelf)

	// Self has direct links to R1 (8ms) and NoRelay (2ms).
	// NoRelay has a fast 2ms link to Target, BUT CanRelay=false so it MUST NOT transit!
	// R1 -> R2 (6ms), R2 -> Target (7ms) => 3-hop path Self -> R1 -> R2 -> Target!
	selfLinks := []types.PeerLink{
		{Target: kR1, RTTMillis: 8.0},
		{Target: kNoRelay, RTTMillis: 2.0},
	}
	peers := []types.PeerNode{
		{
			NodeKey:  kR1,
			Name:     "relay-hop-1",
			Online:   true,
			CanRelay: true,
			Links:    []types.PeerLink{{Target: kR2, RTTMillis: 6.0}},
		},
		{
			NodeKey:  kR2,
			Name:     "relay-hop-2",
			Online:   true,
			CanRelay: true,
			Links:    []types.PeerLink{{Target: kTarget, RTTMillis: 7.0}},
		},
		{
			NodeKey:  kNoRelay,
			Name:     "leaf-no-relay",
			Online:   true,
			CanRelay: false, // Must not forward traffic!
			Links:    []types.PeerLink{{Target: kTarget, RTTMillis: 2.0}},
		},
		{
			NodeKey: kTarget,
			Name:    "dst-target",
			Online:  true,
		},
	}

	r.Recompute(selfLinks, peers)

	rt, ok := r.Lookup(kTarget)
	if !ok {
		t.Fatalf("expected multi-hop route to kTarget")
	}
	if !rt.IsPeerRelayed || len(rt.Hops) != 3 {
		t.Fatalf("expected 3-hop route [R1, R2, Target], got %+v", rt)
	}
	if rt.NextHop != kR1 || rt.Hops[1] != kR2 || rt.Hops[2] != kTarget {
		t.Fatalf("unexpected hop sequence: %+v", rt.Hops)
	}

	// Now suppose a degraded 180ms direct link exists to Target:
	// 3-hop mesh cost is 8 + (6+1.5) + (7+1.5) = 24.0ms << 180ms, so Smart Mesh MUST prefer R1->R2->Target!
	selfLinksWithSlowDirect := append(selfLinks, types.PeerLink{Target: kTarget, RTTMillis: 180.0})
	r.Recompute(selfLinksWithSlowDirect, peers)
	rt2, ok := r.Lookup(kTarget)
	if !ok || !rt2.IsPeerRelayed || rt2.NextHop != kR1 {
		t.Fatalf("expected Smart Mesh to prefer 24ms multi-hop over 180ms degraded direct link, got %+v", rt2)
	}
}

func TestDeterministicTieBreakingAcrossPermutations(t *testing.T) {
	kSelf := types.PublicKey{1}
	kR1 := types.PublicKey{2}
	kR2 := types.PublicKey{3}
	kR3 := types.PublicKey{4}
	kTarget := types.PublicKey{9}

	selfPerms := [][]types.PeerLink{
		{{Target: kR1, RTTMillis: 10}, {Target: kR2, RTTMillis: 10}, {Target: kR3, RTTMillis: 10}},
		{{Target: kR3, RTTMillis: 10}, {Target: kR2, RTTMillis: 10}, {Target: kR1, RTTMillis: 10}},
		{{Target: kR2, RTTMillis: 10}, {Target: kR3, RTTMillis: 10}, {Target: kR1, RTTMillis: 10}},
	}
	peerPerms := [][]types.PeerNode{
		{
			{NodeKey: kR1, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: kTarget, RTTMillis: 10}}},
			{NodeKey: kR2, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: kTarget, RTTMillis: 10}}},
			{NodeKey: kR3, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: kTarget, RTTMillis: 10}}},
			{NodeKey: kTarget, Online: true},
		},
		{
			{NodeKey: kTarget, Online: true},
			{NodeKey: kR3, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: kTarget, RTTMillis: 10}}},
			{NodeKey: kR1, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: kTarget, RTTMillis: 10}}},
			{NodeKey: kR2, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: kTarget, RTTMillis: 10}}},
		},
	}

	for _, sLinks := range selfPerms {
		for _, pNodes := range peerPerms {
			r := mesh.NewRouter(kSelf)
			r.Recompute(sLinks, pNodes)
			rt, ok := r.Lookup(kTarget)
			if !ok {
				t.Fatal("expected route to kTarget")
			}
			// Lexicographically smallest equal-cost relay kR1 must always win regardless of input order.
			if rt.NextHop != kR1 || !slices.Equal(rt.Hops, []types.PublicKey{kR1, kTarget}) {
				t.Fatalf("non-deterministic equal-cost route: got %+v, want [kR1, kTarget]", rt.Hops)
			}
		}
	}
}

func TestIncumbentHysteresisPreventsLoadPingPongAndConfirmsSustainedImprovement(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	kSelf := types.PublicKey{1}
	kR1 := types.PublicKey{2}
	kR2 := types.PublicKey{3}
	kTarget := types.PublicKey{9}

	r := mesh.NewRouterWithClock(kSelf, func() time.Time { return now })

	makeGraph := func(r1Jitter, r2Jitter, r2RTT float64) ([]types.PeerLink, []types.PeerNode) {
		selfLinks := []types.PeerLink{
			{Target: kR1, RTTMillis: 15, JitterMillis: r1Jitter},
			{Target: kR2, RTTMillis: r2RTT, JitterMillis: r2Jitter},
		}
		peers := []types.PeerNode{
			{NodeKey: kR1, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: kTarget, RTTMillis: 15}}},
			{NodeKey: kR2, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: kTarget, RTTMillis: r2RTT}}},
			{NodeKey: kTarget, Online: true},
		}
		return selfLinks, peers
	}

	// Initial convergence: R1 (31.5ms) beats R2 (35.5ms).
	sLinks, peers := makeGraph(0, 0, 17)
	r.Recompute(sLinks, peers)
	if rt, ok := r.LookupRelay(kTarget); !ok || rt.NextHop != kR1 {
		t.Fatalf("initial NextHop = %v, want kR1", rt.NextHop)
	}

	// Simulate self-induced queuing jitter on active R1 (+8ms cost => 39.5ms vs idle R2 35.5ms)
	// across many heartbeats: must NEVER ping-pong to R2!
	for step := 0; step < 10; step++ {
		now = now.Add(5 * time.Second)
		sLinks, peers = makeGraph(4.0, 0, 17)
		r.Recompute(sLinks, peers)
		if rt, _ := r.LookupRelay(kTarget); rt.NextHop != kR1 {
			t.Fatalf("route flapped under normal traffic jitter at step %d: %+v", step, rt)
		}
	}

	// Now R2 genuinely improves to 9ms per hop (19.5ms vs R1 31.5ms: 12ms improvement > margin, < severe bypass).
	// Rapid back-to-back Recomputes within 100ms must count as only 1 challenger sample, keeping R1.
	now = now.Add(time.Second)
	sLinks, peers = makeGraph(0, 0, 9)
	r.Recompute(sLinks, peers)
	now = now.Add(100 * time.Millisecond)
	r.Recompute(sLinks, peers)
	if rt, _ := r.LookupRelay(kTarget); rt.NextHop != kR1 {
		t.Fatalf("route switched before spaced challenger confirmation: %+v", rt)
	}

	// A second confirmed sample >= 900ms later (and well past 12s hold-down) cleanly promotes R2!
	now = now.Add(time.Second)
	r.Recompute(sLinks, peers)
	if rt, _ := r.LookupRelay(kTarget); rt.NextHop != kR2 {
		t.Fatalf("expected sustained challenger kR2 to win after confirmation, got %+v", rt)
	}
}

func TestInstantFailoverOnHopOutageAndAsymmetricRemoteLoss(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	kSelf := types.PublicKey{1}
	kR1 := types.PublicKey{2}
	kR2 := types.PublicKey{3}
	kTarget := types.PublicKey{9}

	r := mesh.NewRouterWithClock(kSelf, func() time.Time { return now })

	// Asymmetric remote hop loss: R1->Target has 30% packet loss (15 + 90 = 105ms),
	// while Target->R1 reports an idle 10ms link. R2<->Target is a clean 22ms link.
	// Router MUST use max(105, 10) = 105ms and avoid broken R1!
	selfLinks := []types.PeerLink{
		{Target: kR1, RTTMillis: 10},
		{Target: kR2, RTTMillis: 18},
	}
	peers := []types.PeerNode{
		{NodeKey: kR1, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: kTarget, RTTMillis: 15, LossRate: 0.30, Proto: types.ProtoUDP}}},
		{NodeKey: kR2, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: kTarget, RTTMillis: 22, Proto: types.ProtoUDP}}},
		{NodeKey: kTarget, Online: true, Links: []types.PeerLink{{Target: kR1, RTTMillis: 10, Proto: types.ProtoUDP}, {Target: kR2, RTTMillis: 22, Proto: types.ProtoUDP}}},
	}
	r.Recompute(selfLinks, peers)
	if rt, ok := r.LookupRelay(kTarget); !ok || rt.NextHop != kR2 {
		t.Fatalf("asymmetric loss on R1->Target was masked by reverse link; got %+v, want kR2", rt)
	}

	// Now R1 heals completely (LossRate=0) while R2 suffers severe 25% loss (+75ms) 50ms later (inside hold-down!):
	// Severe degradation bypass MUST switch immediately to R1 without waiting 12s.
	now = now.Add(50 * time.Millisecond)
	peers[0].Links[0].LossRate = 0
	peers[1].Links[0].LossRate = 0.25
	r.Recompute(selfLinks, peers)
	if rt, ok := r.LookupRelay(kTarget); !ok || rt.NextHop != kR1 {
		t.Fatalf("expected immediate failover away from severely lossy R2, got %+v", rt)
	}

	// 10ms later, R1 goes offline: must fail over immediately (0ms wait) back to R2.
	now = now.Add(10 * time.Millisecond)
	peers[0].Online = false
	peers[1].Links[0].LossRate = 0
	r.Recompute(selfLinks, peers)
	if rt, ok := r.LookupRelay(kTarget); !ok || rt.NextHop != kR2 {
		t.Fatalf("expected instant failover when R1 went offline, got %+v", rt)
	}
}

func TestTwoAlternatingFasterChallengersReplaceSlowIncumbent(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	kSelf := types.PublicKey{1}
	kOld := types.PublicKey{2}
	kAlt1 := types.PublicKey{3}
	kAlt2 := types.PublicKey{4}
	kTarget := types.PublicKey{9}

	r := mesh.NewRouterWithClock(kSelf, func() time.Time { return now })

	recomputeWithCosts := func(oldHop, alt1Hop, alt2Hop float64) {
		selfLinks := []types.PeerLink{
			{Target: kOld, RTTMillis: oldHop},
			{Target: kAlt1, RTTMillis: alt1Hop},
			{Target: kAlt2, RTTMillis: alt2Hop},
		}
		peers := []types.PeerNode{
			{NodeKey: kOld, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: kTarget, RTTMillis: oldHop}}},
			{NodeKey: kAlt1, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: kTarget, RTTMillis: alt1Hop}}},
			{NodeKey: kAlt2, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: kTarget, RTTMillis: alt2Hop}}},
			{NodeKey: kTarget, Online: true},
		}
		r.Recompute(selfLinks, peers)
	}

	// Start with kOld = 30+30+1.5 = 61.5ms while alternates are slower (40+40+1.5 = 81.5ms).
	recomputeWithCosts(30.0, 40.0, 40.0)
	if rt, _ := r.LookupRelay(kTarget); rt.NextHop != kOld {
		t.Fatalf("initial NextHop = %v, want kOld", rt.NextHop)
	}

	// Now kAlt1 and kAlt2 alternate between 41.5ms (20+20+1.5) and 42.5ms (20.5+20.5+1.5)
	// while kOld stays at 61.5ms: must promote a faster alternate on the second confirmation!
	now = now.Add(15 * time.Second)
	recomputeWithCosts(30.0, 20.0, 20.5) // kAlt1 = 41.5ms (#1), kAlt2 = 42.5ms (#2)
	now = now.Add(15 * time.Second)
	recomputeWithCosts(30.0, 20.5, 20.0) // kAlt2 = 41.5ms (#1), kAlt1 = 42.5ms (#2, still >> margin better than 61.5ms)

	rt, ok := r.LookupRelay(kTarget)
	if !ok || rt.NextHop == kOld {
		t.Fatalf("slow 61.5ms incumbent survived alternating 41.5/42.5ms challengers: %+v", rt)
	}
	chosen := rt.NextHop
	// Subsequent 1ms swaps between kAlt1 and kAlt2 must NOT flap the newly promoted route.
	for i := range 6 {
		now = now.Add(15 * time.Second)
		if i%2 == 0 {
			recomputeWithCosts(30.0, 20.0, 20.5)
		} else {
			recomputeWithCosts(30.0, 20.5, 20.0)
		}
		if cur, _ := r.LookupRelay(kTarget); cur.NextHop != chosen {
			t.Fatalf("promoted route flapped between equal alternates at step %d: got %v, want %v", i, cur.NextHop, chosen)
		}
	}
}

func TestReverseProtocolDoesNotInflateOutboundLinkCost(t *testing.T) {
	self, fast, slow, target := types.PublicKey{1}, types.PublicKey{2}, types.PublicKey{3}, types.PublicKey{4}
	router := mesh.NewRouter(self)
	router.Recompute(
		[]types.PeerLink{{Target: fast, RTTMillis: 8}, {Target: slow, RTTMillis: 20}},
		[]types.PeerNode{
			{NodeKey: fast, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: target, Proto: types.ProtoUDP, RTTMillis: 10}}},
			{NodeKey: slow, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: target, Proto: types.ProtoUDP, RTTMillis: 20}}},
			{NodeKey: target, Online: true, Links: []types.PeerLink{{Target: fast, Proto: types.ProtoAnyTLS, RTTMillis: 100}}},
		},
	)
	if rt, ok := router.LookupRelay(target); !ok || rt.NextHop != fast || rt.TotalCostMs != 19.5 {
		t.Fatalf("want 19.5 ms path via measured outbound UDP; got %+v", rt)
	}
}

func TestWithdrawnDirectionCannotBeInferredFromReverseReport(t *testing.T) {
	self, first, backup, target := types.PublicKey{1}, types.PublicKey{2}, types.PublicKey{3}, types.PublicKey{4}
	router := mesh.NewRouter(self)
	direct := []types.PeerLink{{Target: first, RTTMillis: 5}, {Target: backup, RTTMillis: 20}}
	peers := []types.PeerNode{
		{NodeKey: first, Online: true, CanRelay: true},
		{NodeKey: backup, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: target, RTTMillis: 20}}},
		{NodeKey: target, Online: true, Links: []types.PeerLink{{Target: first, RTTMillis: 5}}},
	}
	router.Recompute(direct, peers)
	if route, ok := router.LookupRelay(target); !ok || route.NextHop != first {
		t.Fatalf("initial reverse hint should work while first has not reported, got %+v", route)
	}

	peers[0].Links = []types.PeerLink{{Target: target, RTTMillis: 5, Proto: types.ProtoUDP}}
	router.Recompute(direct, peers)
	if route, ok := router.LookupRelay(target); !ok || route.NextHop != first {
		t.Fatalf("outbound report should keep the first route, got %+v", route)
	}

	peers[0].Links = []types.PeerLink{}
	router.Recompute(direct, peers)
	if route, ok := router.LookupRelay(target); !ok || route.NextHop != backup {
		t.Fatalf("after withdrawal, want the verified backup, got %+v", route)
	}
}

func TestLookupForwardBypassesIncumbentPointingBackToSourceOrPrevious(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	kRelayB := types.PublicKey{2}
	kSourceA := types.PublicKey{1}
	kRelayD := types.PublicKey{4}
	kTargetC := types.PublicKey{9}

	r := mesh.NewRouterWithClock(kRelayB, func() time.Time { return now })

	// Initially Relay B's best path to Target C goes through Source A (20+20+1.5 = 41.5ms vs D 25+25+1.5 = 51.5ms).
	selfLinks := []types.PeerLink{
		{Target: kSourceA, RTTMillis: 20},
		{Target: kRelayD, RTTMillis: 25},
	}
	peers := []types.PeerNode{
		{NodeKey: kSourceA, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: kTargetC, RTTMillis: 20}}},
		{NodeKey: kRelayD, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: kTargetC, RTTMillis: 25}}},
		{NodeKey: kTargetC, Online: true},
	}
	r.Recompute(selfLinks, peers)
	if rt, _ := r.Lookup(kTargetC); rt.NextHop != kSourceA {
		t.Fatalf("expected initial Lookup via kSourceA, got %+v", rt)
	}

	// 1s later (inside 12s hold-down!), D improves to 12+12+1.5 = 25.5ms, so Source A switches to Relay B.
	// Even while B's local Lookup(C) still retains incumbent kSourceA during hold-down,
	// Transit forwarding MUST immediately use kRelayD instead of dropping.
	now = now.Add(time.Second)
	selfLinks[1].RTTMillis = 12
	peers[1].Links[0].RTTMillis = 12
	r.Recompute(selfLinks, peers)

	fwd, ok := r.LookupForward(kTargetC, kSourceA, kSourceA, mesh.MaxMeshHops)
	if !ok || fwd.NextHop != kRelayD {
		t.Fatalf("LookupForward failed to bypass incumbent pointing back to sender: got %+v ok=%v, want kRelayD", fwd, ok)
	}
}

func TestWitnessedDestinationStaysRoutableWhenControlOffline(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	kSelf := types.PublicKey{1}
	kRelay := types.PublicKey{2}
	kExit := types.PublicKey{9}

	r := mesh.NewRouterWithClock(kSelf, func() time.Time { return now })
	selfLinks := []types.PeerLink{{Target: kRelay, RTTMillis: 30, Proto: types.ProtoTCP}}
	peers := []types.PeerNode{
		{
			NodeKey:         kRelay,
			Online:          true,
			CanRelay:        true,
			MeshSourceRoute: true,
			Links:           []types.PeerLink{{Target: kExit, RTTMillis: 110, Proto: types.ProtoUDP}},
		},
		{
			NodeKey: kExit,
			Online:  false, // Control stream to center dropped, but kRelay still sees kExit live!
		},
	}
	configured := map[types.PublicKey][]types.PeerRouteHop{
		kExit: {{Target: kRelay, Proto: types.ProtoTCP}, {Target: kExit, Proto: types.ProtoUDP}},
	}
	r.RecomputeWithRoutes(selfLinks, peers, configured)

	if rt, ok := r.LookupRelay(kExit); !ok || rt.NextHop != kRelay {
		t.Fatalf("expected automatic relay route to witnessed destination, got %+v ok=%v", rt, ok)
	}
	if rt, ok := r.LookupVia(kExit, kRelay); !ok || len(rt.Hops) != 2 || rt.Hops[0] != kRelay || rt.Hops[1] != kExit {
		t.Fatalf("expected pinned relay route to witnessed destination, got %+v ok=%v", rt, ok)
	}

	// Once the online relay stops witnessing kExit, both routes cleanly drop.
	peers[0].Links = nil
	r.RecomputeWithRoutes(selfLinks, peers, configured)
	if _, ok := r.LookupRelay(kExit); ok {
		t.Fatal("expected unwitnessed offline destination to drop automatic route")
	}
	if _, ok := r.LookupVia(kExit, kRelay); ok {
		t.Fatal("expected unwitnessed offline destination to drop pinned route")
	}
}
