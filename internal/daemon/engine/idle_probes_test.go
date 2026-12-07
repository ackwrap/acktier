package engine

import (
	"encoding/json"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestHeartbeatLinkPayload(t *testing.T) {
	now := time.Now()
	r := heartbeatLinkReport{}
	links := []types.PeerLink{{Target: types.PublicKey{1}, RTTMillis: 50, Proto: types.ProtoUDP}}
	wire := func(list []types.PeerLink) string {
		t.Helper()
		raw, err := json.Marshal(types.HeartbeatRequest{Links: r.payload(list)})
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		return string(fields["links"])
	}
	if wire(nil) != "[]" {
		t.Fatal("first empty report missing")
	}
	r = heartbeatLinkReport{links: links, at: now}
	jitter := append([]types.PeerLink(nil), links...)
	jitter[0].RTTMillis = 55
	if wire(jitter) != "" {
		t.Fatal("routine jitter sent a full report")
	}
	jitter[0].RTTMillis = 85
	if wire(jitter) == "" || wire(nil) != "[]" {
		t.Fatal("metric change or withdrawal suppressed")
	}
}

func TestMaintenanceProbesIdleAndWakingPeer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		driver := &scriptedRelayDriver{}
		nodes := newMeshRTTTestNodes(t, driver)
		e, key := nodes.local, nodes.relay.NodeKey
		lease := time.Now().Add(5 * time.Minute)
		e.controlUntil.Store(&lease)
		alternate := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.11:41641"}
		e.selector.SetCandidates(key, []types.Endpoint{alternate})
		round := func(wantPrimary, wantAlternate int, ack bool) {
			t.Helper()
			e.probeMaintenancePeer(key, time.Now())
			synctest.Wait()
			driver.mu.Lock()
			defer driver.mu.Unlock()
			if got, alt := len(driver.sentByEp[nodes.endpoint.Addr]), len(driver.sentByEp[alternate.Addr]); got != wantPrimary || alt != wantAlternate {
				t.Fatalf("sent primary/alternate %d/%d, want %d/%d", got, alt, wantPrimary, wantAlternate)
			}
			if ack && wantPrimary > 0 {
				_, _, id, _, _, err := protocol.DecodeProbePacket(driver.sentByEp[nodes.endpoint.Addr][0])
				if err != nil {
					t.Fatal(err)
				}
				if _, ok, exact := e.selector.ValidateAndRecordProbeRxExact(key, nodes.endpoint, id, 0, peerProbeReplyTTL); !ok || !exact {
					t.Fatal("preferred path probe was not acknowledged")
				}
			}
			clear(driver.sentByEp)
		}
		round(1, 0, true)
		time.Sleep(15 * time.Second)
		round(0, 0, false)
		time.Sleep(15 * time.Second)
		round(1, 0, true)
		time.Sleep(15 * time.Second)
		e.getPeerRuntime(key).txBytes.Add(100)
		round(1, 1, false)
		time.Sleep(2 * time.Minute)
		round(1, 1, false)
	})
}

func TestFiftyNodeHeartbeatSize(t *testing.T) {
	now := time.Now()
	hb := types.HeartbeatRequest{MeshSourceRoute: true, ControlMapPath: "direct", Endpoints: []types.Endpoint{
		{Proto: types.ProtoUDP, Addr: "192.0.2.1:51820"}, {Proto: types.ProtoTCP, Addr: "192.0.2.1:443"},
	}}
	for i := 1; i < 50; i++ {
		hb.Links = append(hb.Links, types.PeerLink{Target: types.PublicKey{byte(i)}, Proto: types.ProtoUDP,
			Protos: []types.TransportProto{types.ProtoUDP, types.ProtoTCP}, RTTMillis: 24.75, JitterMillis: 1.25})
	}
	full, err := json.Marshal(hb)
	if err != nil {
		t.Fatal(err)
	}
	r := heartbeatLinkReport{links: hb.Links, at: now}
	hb.Links = r.payload(hb.Links)
	light, err := json.Marshal(hb)
	if err != nil {
		t.Fatal(err)
	}
	if len(light)*10 >= len(full) {
		t.Fatalf("stable heartbeat still large: %d/%d", len(light), len(full))
	}
	t.Logf("49 stable links and 2 endpoints, heartbeat JSON: full=%d B, light=%d B", len(full), len(light))
}

func TestProbeActivityRequiresPayload(t *testing.T) {
	pr := &peerRuntime{}
	now := time.Now()
	if active, _ := pr.probeActivityLocked(now); active {
		t.Fatal("quiet peer marked active")
	}
	pr.rxBytes.Add(1)
	if active, woke := pr.probeActivityLocked(now); !active || !woke {
		t.Fatal("incoming payload did not wake discovery")
	}
	if active, _ := pr.probeActivityLocked(now.Add(idlePeerAfter)); active {
		t.Fatal("quiet peer stayed active")
	}
}

func TestDeepIdleSkipsOnlyUnusedPeers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		nodes := newMeshRTTTestNodes(t, &scriptedRelayDriver{})
		e := nodes.local
		hop := e.getPeerRuntime(nodes.relay.NodeKey)
		lease := time.Now().Add(time.Hour)
		e.controlUntil.Store(&lease)
		// The scripted transport does not generate replies on its own.
		round := func() {
			e.probeMaintenancePeer(hop.nodeKey, time.Now())
			synctest.Wait()
			if !hop.sleeping.Load() {
				e.selector.RecordRx(hop.nodeKey, nodes.endpoint, time.Millisecond)
			}
		}
		round()
		time.Sleep(deepIdleAfter)
		e.exitNodePeer = hop
		round()
		if hop.sleeping.Load() {
			t.Fatal("exit slept")
		}
		e.exitNodePeer = nil
		e.loadPeerRelayState(map[string]types.PublicKey{nodes.target.NodeKey.String(): hop.nodeKey}, nil)
		round()
		if hop.sleeping.Load() {
			t.Fatal("configured relay slept")
		}
		e.loadPeerRelayState(nil, nil)
		e.recordMeshPayloadHop(hop.nodeKey, buildDummyInnerData(nodes.target.NodeKey, 1))
		round()
		if hop.sleeping.Load() {
			t.Fatal("payload next hop slept")
		}
		time.Sleep(deepIdleAfter)
		e.probeMaintenancePeer(hop.nodeKey, time.Now())
		if !hop.sleeping.Load() {
			t.Fatal("unused hop never slept")
		}
	})
}

func TestSleepingTransitHonorsRequestedProtocol(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		nodes := newMeshRTTTestNodes(t, &scriptedRelayDriver{})
		e, peer := nodes.local, nodes.relay.NodeKey
		lease := time.Now().Add(time.Hour)
		e.controlUntil.Store(&lease)
		if len(e.collectLinks(true)) == 0 {
			t.Fatal("missing initial link")
		}
		pr := e.getPeerRuntime(peer)
		pr.sleeping.Store(true)
		time.Sleep(time.Minute)
		data := buildDummyInnerData(nodes.target.NodeKey, 1)
		if ep, ok := e.transitHopEndpoint(peer, types.ProtoTCP, data); ok || pr.sleeping.Load() {
			t.Fatalf("TCP directive: endpoint=%v, asleep=%t", ep, pr.sleeping.Load())
		}
		ep, ok := e.transitHopEndpoint(peer, types.ProtoUDP, data)
		if !ok || ep != nodes.endpoint || !e.relayEndpointUsable(peer, ep, types.ProtoUDP) || e.relayEndpointUsable(peer, ep, types.ProtoTCP) {
			t.Fatal("queued wake frame ignored the selected endpoint or forced protocol")
		}
		time.Sleep(15*time.Second + time.Millisecond)
		if e.relayEndpointUsable(peer, ep, types.ProtoUDP) || len(e.collectLinks(true)) != 0 {
			t.Fatal("unconfirmed wake edge still usable or advertised")
		}
	})
}
