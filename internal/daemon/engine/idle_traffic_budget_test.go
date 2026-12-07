package engine

import (
	"context"
	"net/http"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

type blockedTCPDriver struct{ blockedHY2Driver }

func (*blockedTCPDriver) Proto() types.TransportProto { return types.ProtoTCP }

func TestTenMinuteIdleTrafficBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		wire := &scriptedRelayDriver{}
		nodes := newMeshRTTTestNodes(t, wire)
		e := nodes.local
		// The healthy direct peer is also the first hop for the silent mesh target.
		jitter := types.PeerNode{NodeKey: mustGenKey(t), Name: "jitter", Online: true}
		natPeer := types.PeerNode{NodeKey: mustGenKey(t), Name: "blocked", Online: true}
		e.netMap.Peers = append(e.netMap.Peers, jitter, natPeer)
		for _, p := range []types.PeerNode{jitter, natPeer} {
			e.peersByKey[p.NodeKey] = &peerRuntime{nodeKey: p.NodeKey, meta: p}
		}
		e.cryptoMgr.SetAuthorizedPeers([]types.PublicKey{jitter.NodeKey, natPeer.NodeKey, nodes.relay.NodeKey, nodes.target.NodeKey})
		jitterEP := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.22:41641"}
		e.selector.RecordRx(jitter.NodeKey, jitterEP, time.Millisecond)
		e.selector.RecordRx(jitter.NodeKey, jitterEP, 400*time.Millisecond)
		tcp, hy2 := &blockedTCPDriver{}, &blockedHY2Driver{}
		e.hub.Register(tcp)
		e.hub.Register(hy2)
		e.selector.SetCandidates(natPeer.NodeKey, []types.Endpoint{
			{Proto: types.ProtoHY2, Addr: "192.0.2.25:443"}, {Proto: types.ProtoTCP, Addr: "192.0.2.25:443"},
		})
		e.selector.SetCandidates(jitter.NodeKey, []types.Endpoint{{Proto: types.ProtoHY2, Addr: "192.0.2.22:443"}})
		lease := time.Now().Add(time.Hour)
		e.controlUntil.Store(&lease)
		e.httpClient.Transport = controlRoundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
		})
		stun := netip.MustParseAddrPort("192.0.2.100:3478")
		mapped := netip.MustParseAddrPort("198.51.100.1:41641")
		e.natDetector.SetSTUNServers(stun.String(), "")
		wire.setOnSend(func(addr string, pkts [][]byte) (int, error) {
			for _, pkt := range pkts {
				if req, ok := protocol.DecodeNATProbeRequest(pkt); ok && addr == stun.String() {
					if _, target, ok := e.consumePendingSTUN(req.Token, stun); ok {
						e.natDetector.RecordObservation(target, stun, mapped, time.Millisecond, nil, 0)
					}
					continue
				}
				kind, _, id, _, _, err := protocol.DecodeProbePacket(pkt)
				if err != nil || kind != protocol.PacketPing {
					continue
				} // Mesh frames get no reply.
				key, ep := nodes.relay.NodeKey, nodes.endpoint
				if addr == jitterEP.Addr {
					key, ep = jitter.NodeKey, jitterEP
				}
				e.selector.ValidateAndRecordProbeRxExact(key, ep, id, 0, peerProbeReplyTTL)
				if ep == jitterEP {
					e.selector.RecordRx(key, ep, time.Millisecond)
					e.selector.RecordRx(key, ep, 400*time.Millisecond)
				}
			}
			return len(pkts), nil
		})
		ctx, cancel := context.WithCancel(t.Context())
		go e.maintenanceLoop(ctx, "http://127.0.0.1", "test")
		synctest.Wait()
		time.Sleep(10*time.Minute - time.Millisecond)
		cancel()
		synctest.Wait()
		meshPackets := wire.countData(nodes.endpoint.Addr)
		if q, ok := e.directPathQuality(e.getPeerRuntime(jitter.NodeKey), jitter.NodeKey); !ok || q.HealthyForIdleProbe() {
			t.Fatal("jittery path did not remain verified and degraded")
		}
		healthy, jittery := wire.count(nodes.endpoint.Addr)-meshPackets, wire.count(jitterEP.Addr)
		stunPackets := wire.count(stun.String())
		var udpPackets int
		for _, pkts := range wire.sentByEp {
			udpPackets += len(pkts)
		}
		total := udpPackets + int(tcp.dials.Load()+hy2.dials.Load())
		t.Logf("10m: healthy=%d jittery=%d silent mesh=%d STUN=%d HY2 dials=%d TCP dials=%d total=%d",
			healthy, jittery, meshPackets, stunPackets, hy2.dials.Load(), tcp.dials.Load(), total)
		if healthy != 20 || jittery != 20 || meshPackets != 2 || tcp.dials.Load() != 2 || hy2.dials.Load() != 3 ||
			stunPackets < 10 || stunPackets > 12 || total > 59 {
			t.Fatal("idle traffic outside the per-path or aggregate budget")
		}
	})
}

func TestIdleMeshRTTLossWakeAndPathChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pr := &peerRuntime{}
		probe := meshRTTProbe{id: 1, path: meshRTTPath{firstEndpoint: types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.1:443"}}}
		try := func() bool {
			probe.id++
			probe.sentAt = time.Now()
			return pr.reserveMeshRTTProbe(probe, true)
		}
		if !try() {
			t.Fatal("first probe suppressed")
		}
		for _, delay := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute} {
			time.Sleep(delay - time.Millisecond)
			if try() {
				t.Fatalf("retried before %s", delay)
			}
			time.Sleep(time.Millisecond)
			if !try() {
				t.Fatalf("no retry at %s", delay)
			}
		}
		probe.path.firstEndpoint.Addr = "192.0.2.2:443"
		if !try() {
			t.Fatal("path change did not reopen discovery")
		}
		pr.txBytes.Add(64)
		if _, woke := pr.probeActivityLocked(time.Now()); !woke || !try() {
			t.Fatal("no immediate payload wakeup")
		}
		if try() {
			t.Fatal("duplicate wake probe")
		}
		time.Sleep(meshProbeInterval)
		if !try() {
			t.Fatal("active cadence not restored")
		}
	})
}

func TestIdleMeshSampleExpiresAfterMissedRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		nodes := newMeshRTTTestNodes(t, &scriptedRelayDriver{})
		e := nodes.local
		pr := e.getPeerRuntime(nodes.target.NodeKey)
		lease := time.Now().Add(time.Hour)
		e.controlUntil.Store(&lease)
		e.probePeerMeshRTT(t.Context(), pr)
		probe, ok := pr.takeMeshProbe(pr.pendingMeshProbe.id)
		if !ok {
			t.Fatal("missing initial mesh probe")
		}
		e.recordPeerMeshRTT(pr, probe)
		_, _, route, _ := e.peekPathDecision(pr, pr.nodeKey)
		for range 9 {
			time.Sleep(30 * time.Second)
			e.selector.RefreshVerifiedRx(nodes.relay.NodeKey, nodes.endpoint)
		}
		if e.measuredMeshRTTMillis(pr, route) <= 0 {
			t.Fatal("successful relay-only sample expired before scheduled refresh")
		}
		time.Sleep(30 * time.Second)
		e.selector.RefreshVerifiedRx(nodes.relay.NodeKey, nodes.endpoint)
		e.probePeerMeshRTT(t.Context(), pr)
		if pr.meshSchedule.at.Equal(probe.sentAt) || e.measuredMeshRTTMillis(pr, route) != 0 {
			t.Fatal("missed refresh kept obsolete sample alive")
		}
	})
}
