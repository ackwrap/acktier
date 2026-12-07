package engine

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

type blockedHY2Driver struct{ dials atomic.Int32 }

func (*blockedHY2Driver) Proto() types.TransportProto { return types.ProtoHY2 }
func (*blockedHY2Driver) LocalAddr() string           { return "127.0.0.1:52000" }
func (*blockedHY2Driver) Close() error                { return nil }
func (d *blockedHY2Driver) Send(context.Context, string, []byte) error {
	d.dials.Add(1)
	return errors.New("unreachable HY2 endpoint")
}

func TestIdleUnreachableAndJitteryCandidateTraffic(t *testing.T) {
	for _, jittery := range []bool{false, true} {
		name := "relay-only"
		if jittery {
			name = "jittery-direct"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				wire := &scriptedRelayDriver{}
				hy2 := &blockedHY2Driver{}
				nodes := newMeshRTTTestNodes(t, wire)
				e := nodes.local
				e.hub.Register(hy2)
				key := nodes.target.NodeKey
				primary := nodes.endpoint
				if jittery {
					key = nodes.relay.NodeKey
					e.selector.RecordRx(key, primary, 300*time.Millisecond)
					if q, ok := e.directPathQuality(e.getPeerRuntime(key), key); !ok || q.HealthyForIdleProbe() {
						t.Fatal("expected jittery verified path")
					}
				}
				ep := types.Endpoint{Proto: types.ProtoHY2, Addr: "192.0.2.123:443"}
				e.selector.SetCandidates(key, []types.Endpoint{ep})
				lease := time.Now().Add(20 * time.Minute)
				e.controlUntil.Store(&lease)
				for tick := 0; tick < 20; tick++ {
					if jittery {
						e.selector.RefreshVerifiedRx(key, primary)
					}
					if e.probeMaintenancePeer(key, time.Now()) {
						t.Fatal("idle peer enqueued for extra rechecks")
					}
					synctest.Wait()
					time.Sleep(15 * time.Second)
				}
				want := int32(1)
				if jittery {
					want = 0
				}
				if dials := hy2.dials.Load(); dials != want {
					t.Fatalf("first 5 minutes: got %d HY2 dials, want %d", dials, want)
				}
				if jittery && len(wire.sentByEp[primary.Addr]) != 10 {
					t.Fatalf("jittery direct keepalives: %d", len(wire.sentByEp[primary.Addr]))
				}
				e.probeMaintenancePeer(key, time.Now())
				synctest.Wait()
				if hy2.dials.Load() != want+1 {
					t.Fatal("missing low-frequency standby discovery")
				}
				time.Sleep(600 * time.Millisecond)
				e.getPeerRuntime(key).txBytes.Add(64)
				e.probeMaintenancePeer(key, time.Now())
				synctest.Wait()
				if hy2.dials.Load() != want+2 {
					t.Fatal("payload wake did not immediately retry cooled candidate")
				}
			})
		})
	}
}

func TestProbeBudgetSkipDoesNotBackOff(t *testing.T) {
	nodes := newMeshRTTTestNodes(t, &scriptedRelayDriver{})
	e, key := nodes.local, nodes.target.NodeKey
	hy2 := &blockedHY2Driver{}
	e.hub.Register(hy2)
	ep := types.Endpoint{Proto: types.ProtoHY2, Addr: "192.0.2.100:443"}
	pr := e.getPeerRuntime(key)
	for range peerOutboundProbeLimit {
		pr.allowOutboundPeerProbe(true)
	}
	e.sendNewPeerProbe(t.Context(), pr, ep, true, nil)
	if hy2.dials.Load() != 0 || !e.selector.AllowCandidateFanout(key, ep) {
		t.Fatal("budget rejection charged a discovery attempt")
	}
}
