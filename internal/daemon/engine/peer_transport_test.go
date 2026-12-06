package engine

import (
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/mesh"
	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/pkg/types"
)

type transportChoiceTCP struct{ scriptedRelayDriver }

func (*transportChoiceTCP) Proto() types.TransportProto { return types.ProtoTCP }

func TestHoldFirstPeerTransportDoesNotUseReachableBackup(t *testing.T) {
	hub := transport.NewHub()
	hub.Register(&scriptedRelayDriver{})
	hub.Register(&transportChoiceTCP{})
	e := &Engine{hub: hub, selector: transport.NewSelector(), meshRouter: mesh.NewRouter(types.PublicKey{9}), relayCli: &RelayClient{}, holdPeerTransport: true}
	pr := &peerRuntime{nodeKey: types.PublicKey{1}}
	e.peersByKey = map[types.PublicKey]*peerRuntime{pr.nodeKey: pr}
	udp := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.1:15662"}
	tcp := types.Endpoint{Proto: types.ProtoTCP, Addr: udp.Addr}
	e.selector.RecordRx(pr.nodeKey, udp, 150*time.Millisecond)
	e.rememberPeerTransport(pr, udp.Proto)
	e.selector.RecordRx(pr.nodeKey, tcp, 10*time.Millisecond)
	e.rememberPeerTransport(pr, tcp.Proto)
	if decision, endpoint, _, _ := e.selectPathDecision(pr, pr.nodeKey); decision != pathDecisionDirect || endpoint != udp {
		t.Fatalf("another transport replaced first UDP path: %v, %v", decision, endpoint)
	}
	checkTransitReport := func() {
		t.Helper()
		ep, ok := e.meshHopEndpoint(pr.nodeKey)
		links := e.collectDirectLinks()
		if !ok || ep != tcp || len(links) != 1 || links[0].Proto != ep.Proto || links[0].RTTMillis != 10 {
			t.Fatalf("transit endpoint %v (ok=%v), advertised links %+v; want usable 10 ms TCP", ep, ok, links)
		}
	}
	checkTransitReport()
	e.selector.RecordSendFailure(pr.nodeKey, udp)
	if decision, endpoint, _, _ := e.selectPathDecision(pr, pr.nodeKey); decision != pathDecisionNone || endpoint != (types.Endpoint{}) {
		t.Fatalf("failed UDP path fell back to another transport: %v, %v", decision, endpoint)
	}
	checkTransitReport()

	e.loadPeerTransports(map[string]types.TransportProto{pr.nodeKey.String(): peerTransportAuto})
	pr.firstTransport.Store(nil)
	if got := e.peerTransportMode(pr.nodeKey); got != "auto" {
		t.Fatalf("peerTransportMode = %q, want auto", got)
	}
	if decision, endpoint, _, _ := e.selectPathDecision(pr, pr.nodeKey); decision != pathDecisionDirect || endpoint != tcp {
		t.Fatalf("explicit auto did not switch to reachable TCP path: %v, %v", decision, endpoint)
	}
}
