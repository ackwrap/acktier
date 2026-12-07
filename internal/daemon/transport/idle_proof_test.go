package transport

import (
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

func TestIdleCapabilityLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewSelector()
		peer := types.PublicKey{1}
		order := types.PeerTransports()
		var endpoints []types.Endpoint
		for _, proto := range order {
			endpoints = append(endpoints, types.Endpoint{Proto: proto, Addr: "203.0.113.1:443"})
		}
		s.SyncCandidates(peer, endpoints)
		for _, ep := range endpoints {
			s.RecordRx(peer, ep, time.Millisecond)
		}
		primary := endpoints[0]
		time.Sleep(20 * time.Minute)
		if _, _, ok := s.BestEndpoint(peer); ok || !slices.Equal(s.ReportedProtos(peer, primary), order[:]) {
			t.Fatal("idle expiry confused forwarding with protocol capabilities")
		}
		probe := func(ep types.Endpoint, id uint64) {
			t.Helper()
			if !s.BeginProbe(peer, ep, id, false) {
				t.Fatal("probe not reserved")
			}
			s.FinishProbe(peer, ep, id, true)
		}
		probe(primary, 1)
		probe(endpoints[1], 2)
		time.Sleep(proofReplyTimeout + time.Millisecond)
		if !s.HasIdleProof(peer, primary) || slices.Contains(s.ReportedProtos(peer, primary), endpoints[1].Proto) {
			t.Fatal("expected one missed primary keepalive and a failed standby")
		}
		probe(primary, 3)
		if !s.HasIdleProof(peer, primary) {
			t.Fatal("revoked before confirmation reply deadline")
		}
		time.Sleep(proofReplyTimeout + time.Millisecond)
		if s.HasIdleProof(peer, primary) {
			t.Fatal("unanswered confirmation still advertised")
		}
		s.RecordSendFailure(peer, endpoints[2])
		if slices.Contains(s.ReportedProtos(peer, primary), endpoints[2].Proto) {
			t.Fatal("failed send still advertised")
		}
		replacement := endpoints[3]
		replacement.Addr = "203.0.113.2:443"
		s.SyncCandidates(peer, []types.Endpoint{primary, replacement})
		if len(s.ReportedProtos(peer, primary)) != 0 {
			t.Fatal("new endpoint inherited old proof")
		}
		s.RecordRx(peer, replacement, time.Millisecond)
		s.OnLocalNetworkChange()
		if len(s.ReportedProtos(peer, primary)) != 0 {
			t.Fatal("previous network proof survived roaming")
		}
	})
}

func TestWakeConfirmationDoesNotRenewItself(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewSelector()
		peer := types.PublicKey{1}
		ep := types.Endpoint{Proto: types.ProtoUDP, Addr: "203.0.113.8:443"}
		s.RecordRx(peer, ep, time.Millisecond)
		time.Sleep(time.Minute)
		start := time.Now()
		if !s.BeginIdleWake(peer, ep, start) || !s.PendingIdleWake(peer, ep, start) {
			t.Fatal("expected one wake window")
		}
		time.Sleep(10 * time.Second)
		if s.BeginIdleWake(peer, ep, time.Now()) {
			t.Fatal("wake deadline extended by traffic")
		}
		time.Sleep(5*time.Second + time.Nanosecond)
		if s.HasIdleProof(peer, ep) || s.PendingIdleWake(peer, ep, start) {
			t.Fatal("expired proof still usable")
		}
		s.RecordRx(peer, ep, time.Millisecond)
		time.Sleep(time.Minute)
		start = time.Now()
		if !s.BeginIdleWake(peer, ep, start) {
			t.Fatal("new verification did not permit a later wake")
		}
		s.RecordSendFailure(peer, ep)
		if s.HasIdleProof(peer, ep) || s.PendingIdleWake(peer, ep, start) {
			t.Fatal("write failure did not close wake window")
		}
	})
}
