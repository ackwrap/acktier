package engine

import (
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/crypto"
	"github.com/ackwrap/acktier/internal/daemon/mesh"
	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestExplicitMeshRouteChecksTransitSupportAndDownstreamProtocols(t *testing.T) {
	self, first, second, target := types.PublicKey{1}, types.PublicKey{2}, types.PublicKey{3}, types.PublicKey{4}
	e := &Engine{meshRouter: mesh.NewRouter(self), selector: transport.NewSelector()}
	e.selector.RecordRx(first, types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.10:41641"}, 5*time.Millisecond)

	chain := []types.PeerRouteHop{{Target: first}, {Target: second}, {Target: target, Proto: types.ProtoTCP}}
	routes := map[types.PublicKey][]types.PeerRouteHop{target: chain}
	e.peerRoutes.Store(&routes)
	localLinks := []types.PeerLink{{Target: first, RTTMillis: 5, Proto: types.ProtoUDP}}
	peers := []types.PeerNode{
		{NodeKey: first, Online: true, CanRelay: true,
			Links: []types.PeerLink{{Target: second, RTTMillis: 10, Proto: types.ProtoUDP}}},
		{NodeKey: second, Online: true, CanRelay: true,
			Links: []types.PeerLink{{Target: target, RTTMillis: 10, Proto: types.ProtoUDP}}},
		{NodeKey: target, Online: true},
	}
	assertUnavailable := func(reason string) {
		t.Helper()
		e.meshRouter.RecomputeWithRoutes(localLinks, peers, routes)
		if plan, got, ok := e.resolveOutboundMeshPlan(target); ok || got != reason {
			t.Fatalf("plan = %+v, reason = %q, ok = %v; want %q", plan, got, ok, reason)
		}
	}

	assertUnavailable("unavailable-peer-relay")
	peers[0].MeshSourceRoute = true
	assertUnavailable("unavailable-peer-relay")
	peers[1].MeshSourceRoute = true
	assertUnavailable("unavailable-tcp")
	peers[1].Links[0].Protos = []types.TransportProto{types.ProtoUDP, types.ProtoTCP}
	e.meshRouter.RecomputeWithRoutes(localLinks, peers, routes)
	plan, reason, ok := e.resolveOutboundMeshPlan(target)
	if !ok || plan.nextHop != first || len(plan.remaining) != 2 || plan.remaining[1].Proto != types.ProtoTCP {
		t.Fatalf("verified route to a legacy destination is unavailable: %+v %q", plan, reason)
	}
	peers[1].Links[0].Protos = nil
	assertUnavailable("unavailable-tcp")

	// An ordinary first-hop pin still uses the legacy frame through old relays.
	peers[0].MeshSourceRoute = false
	legacy := map[types.PublicKey][]types.PeerRouteHop{target: {{Target: first}}}
	e.peerRoutes.Store(&legacy)
	e.meshRouter.RecomputeWithRoutes(localLinks, peers, legacy)
	if plan, reason, ok := e.resolveOutboundMeshPlan(target); !ok || plan.nextHop != first || len(plan.remaining) != 0 {
		t.Fatalf("legacy first-hop pin is unavailable: %+v %q", plan, reason)
	}
}

func TestExplicitLastHopAutoDoesNotInsertAnUnconfiguredRelay(t *testing.T) {
	manager := crypto.NewManager(types.PrivateKey{1})
	source, alternate, target := types.PublicKey{2}, types.PublicKey{3}, types.PublicKey{4}
	e := &Engine{
		cryptoMgr: manager, meshRouter: mesh.NewRouter(manager.LocalPublicKey()), selector: transport.NewSelector(),
	}
	e.selector.RecordRx(alternate, types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.11:41641"}, 5*time.Millisecond)
	e.meshRouter.Recompute(
		[]types.PeerLink{{Target: alternate, RTTMillis: 5}},
		[]types.PeerNode{
			{NodeKey: alternate, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: target, RTTMillis: 10}}},
			{NodeKey: target, Online: true},
		},
	)
	frame := protocol.MeshForward{Source: source, Previous: source, Target: target, TTL: 3}
	if next, _, ok := e.nextHopForMeshFrame(frame); !ok || next != alternate {
		t.Fatalf("automatic traffic should have an available backup, got %v %v", next, ok)
	}
	frame.Route = []protocol.MeshRouteHop{{}}
	if next, _, _, _, ok := e.advanceMeshHop(frame); ok {
		t.Fatalf("explicit final hop should not silently insert %v", next)
	}
}
