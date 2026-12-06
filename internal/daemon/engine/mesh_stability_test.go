package engine

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/crypto"
	"github.com/ackwrap/acktier/internal/daemon/mesh"
	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestInboundPeerRelayPacketDoesNotHijackHealthyDirectPath(t *testing.T) {
	st, err := state.LoadOrCreate("")
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(Options{State: st, TUN: tun.NewMemoryDevice("stab-rx", 0)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })

	peerPriv, err := types.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	relayKey := types.PublicKey{7}
	selfKey := e.cryptoMgr.LocalPublicKey()
	peerKey := peerPriv.Public()

	peerCrypto := crypto.NewManager(peerPriv)
	e.cryptoMgr.SetAuthorizedPeers([]types.PublicKey{peerKey, relayKey})
	peerCrypto.SetAuthorizedPeers([]types.PublicKey{selfKey, relayKey})

	initPkt, err := peerCrypto.InitiateHandshake(selfKey)
	if err != nil {
		t.Fatal(err)
	}
	_, ackPkt, _, err := e.cryptoMgr.HandleHandshakeInit(initPkt)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := peerCrypto.HandleHandshakeAck(ackPkt); err != nil {
		t.Fatal(err)
	}

	selfV4 := netip.MustParseAddr("100.64.0.1")
	peerV4 := netip.MustParseAddr("100.64.0.2")
	pr := &peerRuntime{
		nodeKey: peerKey,
		meta:    types.PeerNode{NodeKey: peerKey, Online: true, IPv4: peerV4},
	}
	e.mu.Lock()
	e.netMap.Self = types.PeerNode{NodeKey: selfKey, IPv4: selfV4}
	e.peersByKey[peerKey] = pr
	e.peersByIP[peerV4] = pr
	e.mu.Unlock()
	e.pktFilter.SetRules([]types.FilterRule{
		{
			Action:      types.FilterAccept,
			SrcPrefixes: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/24")},
			DstPrefixes: []netip.Prefix{netip.PrefixFrom(selfV4, 32)},
		},
	})

	directEp := types.Endpoint{Proto: types.ProtoUDP, Addr: "198.51.100.10:51820"}
	e.selector.RecordRx(peerKey, directEp, 8*time.Millisecond)
	e.meshRouter.Recompute(
		[]types.PeerLink{
			{Target: peerKey, RTTMillis: 8},
			{Target: relayKey, RTTMillis: 45},
		},
		[]types.PeerNode{
			{NodeKey: relayKey, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: peerKey, RTTMillis: 45}}},
			{NodeKey: peerKey, Online: true},
		},
	)

	// Deliver an authenticated inbound data packet from peerKey over sourcePeerRelay:
	// this MUST NOT lock self onto the slower 91.5ms PeerMesh path!
	innerIP := pktutil.BuildUDPPacket(peerV4, selfV4, 12345, 8080, []byte("hello-over-relay"))
	wirePkt, err := peerCrypto.SealPacket(selfKey, innerIP)
	if err != nil {
		t.Fatal(err)
	}
	if plain := e.acceptInboundData(wirePkt, types.Endpoint{}, sourcePeerRelay, peerKey); plain == nil {
		t.Fatal("expected inbound peer-relayed data packet to be accepted")
	}

	decision, ep, _, _ := e.selectPathDecision(pr, peerKey)
	if decision != pathDecisionDirect || ep != directEp {
		t.Fatalf("inbound peer-relay packet hijacked healthy 8ms direct path: got decision=%v ep=%v", decision, ep)
	}
}

func TestSelectPathDecisionSchmittTriggerPreventsBoundaryOscillation(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	selfKey := types.PublicKey{1}
	relayKey := types.PublicKey{2}
	peerKey := types.PublicKey{3}

	hub := transport.NewHub()
	hub.Register(&scriptedRelayDriver{})
	pr := &peerRuntime{nodeKey: peerKey}
	e := &Engine{
		hub:        hub,
		selector:   transport.NewSelector(),
		meshRouter: mesh.NewRouterWithClock(selfKey, func() time.Time { return now }),
		relayCli:   &RelayClient{},
		peersByKey: map[types.PublicKey]*peerRuntime{peerKey: pr},
		nowFn:      func() time.Time { return now },
	}

	// PeerMesh route cost: 19 + 19.5 + 1.5 = 40.0ms.
	e.meshRouter.Recompute(
		[]types.PeerLink{{Target: relayKey, RTTMillis: 19.0}},
		[]types.PeerNode{
			{NodeKey: relayKey, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: peerKey, RTTMillis: 19.5}}},
			{NodeKey: peerKey, Online: true},
		},
	)

	directEp := types.Endpoint{Proto: types.ProtoUDP, Addr: "198.51.100.20:51820"}
	e.selector.RecordRx(peerKey, directEp, 45*time.Millisecond)
	if got, _, _, _ := e.selectPathDecision(pr, peerKey); got != pathDecisionDirect {
		t.Fatalf("initial decision = %v, want Direct", got)
	}

	// Mild degradation past the old 50ms threshold (EffectiveCostMs ~52.4ms, still < 40 + 15ms entry margin)
	// must NOT trigger a switch to PeerMesh.
	for range 8 {
		e.selector.RecordRx(peerKey, directEp, 50*time.Millisecond)
	}
	now = now.Add(9 * time.Second)
	if got, _, _, _ := e.selectPathDecision(pr, peerKey); got != pathDecisionDirect {
		t.Fatalf("mild boundary jitter switched away from Direct: got %v", got)
	}

	// Sustained heavy degradation (~68ms > 40 + 15ms) past hold-down demotes Direct -> PeerMesh.
	for range 12 {
		e.selector.RecordRx(peerKey, directEp, 70*time.Millisecond)
	}
	if got, _, _, _ := e.selectPathDecision(pr, peerKey); got != pathDecisionPeerMesh {
		t.Fatalf("expected degraded 70ms Direct to demote to 40ms PeerMesh, got %v", got)
	}

	// 1. Even if Direct briefly heals to ~18ms at +4s (< 10s demotion hold-down), keep PeerMesh.
	now = now.Add(4 * time.Second)
	for range 20 {
		e.selector.RecordRx(peerKey, directEp, 18*time.Millisecond)
	}
	if got, _, _, _ := e.selectPathDecision(pr, peerKey); got != pathDecisionPeerMesh {
		t.Fatalf("recovered Direct preempted PeerMesh before recovery hold-down elapsed: got %v", got)
	}

	// 2. Well past the 10s hold-down (+15s), hovering around ~48ms (inside the 45..55ms Schmitt-trigger deadband)
	// must STILL never bounce back to Direct!
	now = now.Add(11 * time.Second)
	for range 20 {
		e.selector.RecordRx(peerKey, directEp, 48*time.Millisecond)
	}
	if got, _, _, _ := e.selectPathDecision(pr, peerKey); got != pathDecisionPeerMesh {
		t.Fatalf("path oscillated back to Direct inside Schmitt-trigger deadband: got %v", got)
	}

	// 3. Once Direct genuinely heals to ~18ms (<= 45ms exit threshold) and hold-down has elapsed, cleanly return to Direct.
	now = now.Add(time.Second)
	for range 20 {
		e.selector.RecordRx(peerKey, directEp, 18*time.Millisecond)
	}
	if got, _, _, _ := e.selectPathDecision(pr, peerKey); got != pathDecisionDirect {
		t.Fatalf("expected healthy 18ms Direct to recover after hold-down, got %v", got)
	}

	// Direct link failure must fail over IMMEDIATELY (0ms delay) back to PeerMesh!
	e.selector.RecordSendFailure(peerKey, directEp)
	if got, _, _, _ := e.selectPathDecision(pr, peerKey); got != pathDecisionPeerMesh {
		t.Fatalf("expected instant failover to PeerMesh on Direct send failure, got %v", got)
	}
}

func TestUncalibratedDirectHandshakeUsesConservativeMeshLinkCost(t *testing.T) {
	peerKey := types.PublicKey{5}
	hub := transport.NewHub()
	hub.Register(&scriptedRelayDriver{})
	pr := &peerRuntime{nodeKey: peerKey}
	e := &Engine{
		hub:        hub,
		selector:   transport.NewSelector(),
		peersByKey: map[types.PublicKey]*peerRuntime{peerKey: pr},
	}
	ep := types.Endpoint{Proto: types.ProtoUDP, Addr: "198.51.100.55:51820"}

	// Zero RTT sample (PacketHandshakeAck before calibration Pong): must NOT advertise as 5ms/15ms!
	e.selector.RecordRx(peerKey, ep, 0)
	links := e.collectDirectLinks()
	if len(links) != 1 || links[0].RTTMillis < 50.0 {
		t.Fatalf("uncalibrated WAN handshake advertised overly optimistic RTT: %+v", links)
	}

	// Once a real 7ms Pong sample arrives, collectDirectLinks must report the true measured RTT.
	e.selector.RecordRx(peerKey, ep, 7*time.Millisecond)
	links = e.collectDirectLinks()
	if len(links) != 1 || links[0].RTTMillis > 10.0 {
		t.Fatalf("calibrated link did not report measured RTT: %+v", links)
	}
}

func TestTransitNextHopBypassesIncumbentPointingBackToSource(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	kSourceA := types.PublicKey{1}
	kRelayB := types.PublicKey{2}
	kRelayD := types.PublicKey{4}
	kTargetC := types.PublicKey{9}

	hub := transport.NewHub()
	hub.Register(&scriptedRelayDriver{})
	e := &Engine{
		hub:        hub,
		selector:   transport.NewSelector(),
		meshRouter: mesh.NewRouterWithClock(kRelayB, func() time.Time { return now }),
		peersByKey: map[types.PublicKey]*peerRuntime{
			kSourceA: {nodeKey: kSourceA},
			kRelayD:  {nodeKey: kRelayD},
			kTargetC: {nodeKey: kTargetC},
		},
	}
	epA := types.Endpoint{Proto: types.ProtoUDP, Addr: "198.51.100.1:51820"}
	epD := types.Endpoint{Proto: types.ProtoUDP, Addr: "198.51.100.4:51820"}
	e.selector.RecordRx(kSourceA, epA, 15*time.Millisecond)
	e.selector.RecordRx(kRelayD, epD, 25*time.Millisecond)

	// Relay B's incumbent route to Target C points through Source A.
	e.meshRouter.Recompute(
		[]types.PeerLink{{Target: kSourceA, RTTMillis: 15}, {Target: kRelayD, RTTMillis: 25}},
		[]types.PeerNode{
			{NodeKey: kSourceA, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: kTargetC, RTTMillis: 15}}},
			{NodeKey: kRelayD, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: kTargetC, RTTMillis: 25}}},
			{NodeKey: kTargetC, Online: true},
		},
	)

	// Source A sends a transit packet via Relay B to Target C: nextHopForMeshFrame MUST pick Relay D!
	nextPeer, nextEp, ok := e.nextHopForMeshFrame(protocol.MeshForward{
		TTL:      3,
		Previous: kSourceA,
		Source:   kSourceA,
		Target:   kTargetC,
	})
	if !ok || nextPeer != kRelayD || nextEp != epD {
		t.Fatalf("transit relay dropped frame instead of using alternate kRelayD: next=%v ep=%v ok=%v", nextPeer, nextEp, ok)
	}
}

func TestTransitNextHopRespectsRemainingTTL(t *testing.T) {
	self, source, cheap := types.PublicKey{1}, types.PublicKey{2}, types.PublicKey{3}
	middle, backup, target := types.PublicKey{4}, types.PublicKey{5}, types.PublicKey{6}
	e := &Engine{meshRouter: mesh.NewRouter(self), selector: transport.NewSelector()}
	e.selector.RecordRx(cheap, types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.3:41641"}, 5*time.Millisecond)
	e.selector.RecordRx(backup, types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.5:41641"}, 25*time.Millisecond)
	e.meshRouter.Recompute(
		[]types.PeerLink{{Target: cheap, RTTMillis: 5}, {Target: backup, RTTMillis: 25}},
		[]types.PeerNode{
			{NodeKey: cheap, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: middle, RTTMillis: 5}}},
			{NodeKey: middle, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: target, RTTMillis: 5}}},
			{NodeKey: backup, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: target, RTTMillis: 10}}},
			{NodeKey: target, Online: true},
		},
	)
	frame := protocol.MeshForward{Source: source, Previous: source, Target: target}
	check := func(ttl byte, want types.PublicKey) {
		t.Helper()
		frame.TTL = ttl
		if next, _, _, _, ok := e.advanceMeshHop(frame); ok != !want.IsZero() || next != want {
			t.Fatalf("with TTL %d, got next peer %v (ok=%v), want %v", ttl, next, ok, want)
		}
	}
	check(2, backup)
	check(3, cheap)
	check(1, types.PublicKey{})

	e.selector.RecordRx(target, types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.6:41641"}, 45*time.Millisecond)
	check(1, target)
	check(0, types.PublicKey{})
}

func TestTransitNextHopRefreshesGraphAfterLocalEndpointFailure(t *testing.T) {
	self, source, preferred, backup, target := types.PublicKey{1}, types.PublicKey{2}, types.PublicKey{3}, types.PublicKey{4}, types.PublicKey{5}
	hub := transport.NewHub()
	hub.Register(&scriptedRelayDriver{})
	e := &Engine{
		hub: hub, meshRouter: mesh.NewRouter(self), selector: transport.NewSelector(),
		netMap: types.NetMap{Peers: []types.PeerNode{
			{NodeKey: preferred, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: target, RTTMillis: 5}}},
			{NodeKey: backup, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: target, RTTMillis: 15}}},
			{NodeKey: target, Online: true},
		}},
		peersByKey: map[types.PublicKey]*peerRuntime{
			preferred: {nodeKey: preferred},
			backup:    {nodeKey: backup},
		},
	}
	first := types.Endpoint{Proto: types.ProtoUDP, Addr: "198.51.100.3:51820"}
	second := types.Endpoint{Proto: types.ProtoUDP, Addr: "198.51.100.4:51820"}
	e.selector.RecordRx(preferred, first, 5*time.Millisecond)
	e.selector.RecordRx(backup, second, 15*time.Millisecond)
	e.recomputeMeshRoutes()

	frame := protocol.MeshForward{Source: source, Previous: source, Target: target, TTL: 3}
	if next, ep, ok := e.nextHopForMeshFrame(frame); !ok || next != preferred || ep != first {
		t.Fatalf("initial transit hop = %v %v %v; want preferred", next, ep, ok)
	}
	e.selector.RecordSendFailure(preferred, first)
	if next, ep, ok := e.nextHopForMeshFrame(frame); !ok || next != backup || ep != second {
		t.Fatalf("transit hop after failure = %v %v %v; want backup", next, ep, ok)
	}
}

func TestConcurrentPathDecisionCommitsAtomicStateAndPeekIsReadOnly(t *testing.T) {
	var nowNano atomic.Int64
	nowNano.Store(time.Unix(1_700_000_000, 0).UnixNano())
	clock := func() time.Time { return time.Unix(0, nowNano.Load()) }

	selfKey := types.PublicKey{1}
	relayKey := types.PublicKey{2}
	peerKey := types.PublicKey{3}

	hub := transport.NewHub()
	hub.Register(&scriptedRelayDriver{})
	pr := &peerRuntime{nodeKey: peerKey}
	e := &Engine{
		hub:        hub,
		selector:   transport.NewSelector(),
		meshRouter: mesh.NewRouterWithClock(selfKey, clock),
		relayCli:   &RelayClient{},
		peersByKey: map[types.PublicKey]*peerRuntime{peerKey: pr},
		nowFn:      clock,
	}
	e.meshRouter.Recompute(
		[]types.PeerLink{{Target: relayKey, RTTMillis: 15}},
		[]types.PeerNode{
			{NodeKey: relayKey, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: peerKey, RTTMillis: 15}}},
			{NodeKey: peerKey, Online: true},
		},
	)
	directEp := types.Endpoint{Proto: types.ProtoUDP, Addr: "198.51.100.30:51820"}
	e.selector.RecordRx(peerKey, directEp, 20*time.Millisecond)

	// Read-only peekPathDecision must never initialize or mutate pr.autoPath.
	if mode, _, _, _ := e.peekPathDecision(pr, peerKey); mode != pathDecisionDirect {
		t.Fatalf("peekPathDecision = %v, want Direct", mode)
	}
	if pr.autoPath.Load() != nil {
		t.Fatal("peekPathDecision mutated autoPath state")
	}

	// Hammer concurrent selectPathDecision + peekPathDecision while Direct degrades and recovers;
	// Direct stays verified throughout, so any PeerMesh state MUST carry a non-zero demotedFromDirectNano!
	var wg sync.WaitGroup
	var stop atomic.Bool
	errCh := make(chan string, 1)

	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				_, _, _, _ = e.selectPathDecision(pr, peerKey)
				_, _, _, _ = e.peekPathDecision(pr, peerKey)
				if st := pr.autoPath.Load(); st != nil && st.mode == pathDecisionPeerMesh && st.demotedFromDirectNano == 0 {
					select {
					case errCh <- "torn autoPathState: mode=PeerMesh with demotedFromDirectNano=0":
					default:
					}
					return
				}
			}
		}()
	}

	for iter := range 60 {
		if iter%2 == 0 {
			for range 6 {
				e.selector.RecordRx(peerKey, directEp, 85*time.Millisecond)
			}
		} else {
			for range 6 {
				e.selector.RecordRx(peerKey, directEp, 15*time.Millisecond)
			}
		}
		nowNano.Add(int64(11 * time.Second))
	}
	stop.Store(true)
	wg.Wait()

	select {
	case msg := <-errCh:
		t.Fatal(msg)
	default:
	}
}
