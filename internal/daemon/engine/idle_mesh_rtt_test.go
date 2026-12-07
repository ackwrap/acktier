package engine

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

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
