package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

type meshRTTTestNodes struct {
	local, remote *Engine
	target, relay types.PeerNode
	endpoint      types.Endpoint
}

func newMeshRTTTestNodes(t *testing.T, driver *scriptedRelayDriver) meshRTTTestNodes {
	t.Helper()
	a := newRelayTestEngine(t, driver)
	c := newRelayTestEngine(t, &scriptedRelayDriver{})
	target := types.PeerNode{NodeKey: c.cryptoMgr.LocalPublicKey(), Name: "target", Online: true}
	relay := types.PeerNode{
		NodeKey: mustGenKey(t), Name: "relay", Online: true, CanRelay: true, MeshSourceRoute: true,
		Links: []types.PeerLink{{
			Target: target.NodeKey, Proto: types.ProtoUDP, RTTMillis: 80,
			Protos: []types.TransportProto{types.ProtoUDP, types.ProtoTCP},
		}},
	}
	endpoint := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.10:41641"}
	local := a.cryptoMgr.LocalPublicKey()
	a.mu.Lock()
	a.netMap.Self = types.PeerNode{NodeKey: local, Name: "local"}
	a.netMap.Peers = []types.PeerNode{target, relay}
	for _, p := range a.netMap.Peers {
		a.peersByKey[p.NodeKey] = &peerRuntime{nodeKey: p.NodeKey, meta: p}
	}
	a.mu.Unlock()
	a.cryptoMgr.SetAuthorizedPeers([]types.PublicKey{target.NodeKey, relay.NodeKey})
	c.cryptoMgr.SetAuthorizedPeers([]types.PublicKey{local})
	lease := time.Now().Add(time.Minute)
	a.controlUntil.Store(&lease)
	a.selector.RecordRx(relay.NodeKey, endpoint, 12*time.Millisecond)
	a.recomputeMeshRoutes()
	return meshRTTTestNodes{local: a, remote: c, target: target, relay: relay, endpoint: endpoint}
}

func TestMeshRTTReplyBelongsToProbedPath(t *testing.T) {
	for _, change := range []string{"same path", "next relay", "next protocol", "first endpoint"} {
		t.Run(change, func(t *testing.T) {
			driver := &scriptedRelayDriver{}
			nodes := newMeshRTTTestNodes(t, driver)
			a, c := nodes.local, nodes.remote
			pr := a.getPeerRuntime(nodes.target.NodeKey)
			a.probePeerMeshRTT(t.Context(), pr)
			if got := driver.countData(nodes.endpoint.Addr); got != 1 {
				t.Fatalf("sent %d probes on the original path, want one", got)
			}
			pr.mu.RLock()
			probe := pr.pendingMeshProbe
			pr.mu.RUnlock()
			pong, err := c.buildAuthProbe(protocol.PacketPong, a.cryptoMgr.LocalPublicKey(), probe.id, probe.sentAt.UnixNano(), "")
			if err != nil {
				t.Fatal(err)
			}

			switch change {
			case "next relay":
				replacement := nodes.relay
				replacement.NodeKey, replacement.Name = mustGenKey(t), "replacement"
				withdrawn := nodes.relay
				withdrawn.Links = []types.PeerLink{}
				a.mu.Lock()
				a.netMap.Peers = []types.PeerNode{nodes.target, withdrawn, replacement}
				a.peersByKey[replacement.NodeKey] = &peerRuntime{nodeKey: replacement.NodeKey, meta: replacement}
				a.mu.Unlock()
				ep := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.20:41641"}
				a.selector.RecordRx(replacement.NodeKey, ep, time.Millisecond)
				a.recomputeMeshRoutes()
			case "next protocol":
				updated := nodes.relay
				link := updated.Links[0]
				link.Proto = types.ProtoTCP
				updated.Links = []types.PeerLink{link}
				a.mu.Lock()
				a.netMap.Peers = []types.PeerNode{nodes.target, updated}
				a.mu.Unlock()
				a.recomputeMeshRoutes()
			case "first endpoint":
				a.selector.RecordSendFailure(nodes.relay.NodeKey, nodes.endpoint)
				ep := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.11:41641"}
				a.selector.RecordRx(nodes.relay.NodeKey, ep, time.Millisecond)
				a.recomputeMeshRoutes()
			}
			mode, _, route, _ := a.peekPathDecision(pr, nodes.target.NodeKey)
			plan, ok := a.meshPlanForRoute(nodes.target.NodeKey, route)
			wantSample := change == "same path"
			if mode != pathDecisionPeerMesh || !ok || (a.meshRTTPathForPlan(plan) == probe.path) != wantSample {
				t.Fatalf("test did not establish the expected active route: %+v, mode=%v", route, mode)
			}
			a.handleIncomingWirePacket(pong, types.Endpoint{}, sourcePeerRelay, nodes.target.NodeKey, 0)
			got := a.measuredMeshRTTMillis(pr, route)
			pr.mu.RLock()
			cached := pr.lastMeshRTT.micros
			pr.mu.RUnlock()
			if (got > 0) != wantSample || (cached > 0) != wantSample {
				t.Fatalf("RTT %.3f ms, cached %d μs, want sample=%t", got, cached, wantSample)
			}
		})
	}
}

func TestMeshRTTEstimateDoesNotBorrowAnotherProtocol(t *testing.T) {
	nodes := newMeshRTTTestNodes(t, &scriptedRelayDriver{})
	a := nodes.local
	a.loadPeerRelayState(nil, map[string][]types.PeerRouteHop{
		nodes.target.NodeKey.String(): {
			{Target: nodes.relay.NodeKey, Proto: types.ProtoUDP},
			{Target: nodes.target.NodeKey, Proto: types.ProtoTCP},
		},
	})
	a.recomputeMeshRoutes()
	found := false
	for _, p := range a.Status().Peers {
		if p.Name == nodes.target.Name {
			found = true
			if p.ActivePath != "peer-relay" || len(p.PathHops) != 2 || p.PathHops[1].Protocol != "tcp" || p.RTTMillis != 0 {
				t.Fatalf("expected a usable UDP/TCP path with no end-to-end sample: %+v", p)
			}
		}
	}
	if !found {
		t.Fatal("target missing from status")
	}
	for _, r := range a.MeshStatus().Routes {
		if r.TargetName == nodes.target.Name {
			if r.EstRTTMillis != 0 {
				t.Fatalf("estimated %v ms using the second hop's UDP RTT for its TCP path", r.EstRTTMillis)
			}
			return
		}
	}
	t.Fatal("target missing from mesh route diagnostics")
}

func TestMeshRTTProbeSendDoesNotHoldHeartbeat(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var enterOnce sync.Once
	driver := &scriptedRelayDriver{
		onSend: func(_ string, frames [][]byte) (int, error) {
			if len(frames) != 0 && isMeshForwardedDataFrame(frames[0]) {
				enterOnce.Do(func() { close(entered) })
				<-release
			}
			return 0, nil
		},
	}
	a := newMeshRTTTestNodes(t, driver).local
	heartbeats := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/api/v1/node/heartbeat" {
			select {
			case heartbeats <- struct{}{}:
			default:
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	defer close(release)
	go a.maintenanceLoop(ctx, server.URL, "test-token")

	select {
	case <-entered:
	case <-time.After(20 * time.Second):
		t.Fatal("mesh probe did not reach the blocking transport")
	}
	a.requestImmediateHeartbeat()
	select {
	case <-heartbeats:
	case <-time.After(time.Second):
		t.Fatal("mesh probe blocked the control heartbeat")
	}
}
