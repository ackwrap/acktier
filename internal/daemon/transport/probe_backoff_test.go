package transport

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

func TestCandidateRetryIntervalsAndProof(t *testing.T) {
	for _, proto := range []types.TransportProto{types.ProtoUDP, types.ProtoHY2} {
		t.Run(string(proto), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := NewSelector()
				key := types.PublicKey{1}
				ep := types.Endpoint{Proto: proto, Addr: "192.0.2.1:443"}
				id := uint64(1)
				first := time.Second
				if proto == types.ProtoUDP {
					first = udpStartupWindow
				}
				for round, wait := range []time.Duration{first, 15 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute} {
					if !s.BeginCandidateProbe(key, ep, id, true, false) {
						t.Fatalf("attempt %d not admitted", id)
					}
					// UDP writes succeed but never get a reply; HY2 dials fail.
					s.FinishProbe(key, ep, id, proto == types.ProtoUDP)
					time.Sleep(wait - time.Millisecond)
					id++
					if (round != 0 || proto != types.ProtoUDP) && s.BeginCandidateProbe(key, ep, id, false, false) {
						t.Fatalf("retried before %s", wait)
					}
					time.Sleep(time.Millisecond)
				}
				if !s.BeginCandidateProbe(key, ep, id, true, false) {
					t.Fatal("missing capped retry")
				}
				// A real response can arrive before the writer returns.
				if _, ok, exact := s.ValidateAndRecordProbeRxExact(key, ep, id, 0, time.Second); !ok || !exact {
					t.Fatal("round trip rejected")
				}
				s.FinishProbe(key, ep, id, true)
				if !s.AllowCandidateFanout(key, ep) {
					t.Fatal("old completion put a verified path back into cooldown")
				}
			})
		})
	}
}

func TestCandidateRetryScopeAndRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewSelector()
		a, b := types.PublicKey{1}, types.PublicKey{2}
		udp := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.1:443"}
		hy2 := types.Endpoint{Proto: types.ProtoHY2, Addr: udp.Addr}
		tcp := types.Endpoint{Proto: types.ProtoTCP, Addr: udp.Addr}
		other := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.2:443"}
		s.SyncCandidates(a, []types.Endpoint{udp, hy2, tcp})
		for _, key := range []types.PublicKey{a, b} {
			if !s.BeginCandidateProbe(key, hy2, 1, false, false) {
				t.Fatal("peer interference")
			}
			s.FinishProbe(key, hy2, 1, true)
		}
		s.SyncCandidates(a, []types.Endpoint{tcp, hy2, udp, udp})
		s.SetCandidates(a, []types.Endpoint{hy2})
		if s.AllowCandidateFanout(a, hy2) || !s.AllowCandidateFanout(a, udp) || !s.AllowCandidateFanout(a, other) {
			t.Fatal("candidate identity or identical set reset is incorrect")
		}
		s.SyncCandidates(a, []types.Endpoint{hy2, tcp})
		if !s.AllowCandidateFanout(a, hy2) || s.AllowCandidateFanout(b, hy2) {
			t.Fatal("removal did not reset only the changed peer")
		}
		time.Sleep(time.Second)
		if !s.BeginCandidateProbe(a, hy2, 2, false, false) {
			t.Fatal("missing discovery retry after fanout")
		}
		s.RecordRx(a, tcp, time.Millisecond)
		if !s.RecordSendFailure(a, tcp) || !s.AllowCandidateFanout(a, hy2) {
			t.Fatal("loss of active path did not unlock standby")
		}
		time.Sleep(time.Second)
		if !s.BeginCandidateProbe(a, hy2, 3, false, false) {
			t.Fatal("missing discovery retry after path loss")
		}
		if s.RecordSendFailure(a, tcp) || s.AllowCandidateFanout(a, hy2) {
			t.Fatal("repeat failure released cooldown")
		}
		s.OnLocalNetworkChange()
		if !s.AllowCandidateFanout(a, hy2) || !s.AllowCandidateFanout(b, hy2) {
			t.Fatal("network refresh did not release all candidates")
		}
		if _, ok, _ := s.ValidateAndRecordProbeRxExact(a, hy2, 3, 0, time.Second); ok {
			t.Fatal("accepted stale proof after roaming")
		}
	})
}

func TestPunchBurstSharesRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewSelector()
		key := types.PublicKey{2}
		ep := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.1:443"}
		s.BeginCandidateProbe(key, ep, 10, false, false)
		time.Sleep(udpStartupWindow)
		for i := 1; i <= 3; i++ {
			if !s.BeginCandidateProbe(key, ep, uint64(i), false, true) {
				t.Fatalf("blocked startup punch %d", i)
			}
			s.FinishProbe(key, ep, uint64(i), true)
			time.Sleep(40 * time.Millisecond)
		}
		if s.BeginCandidateProbe(key, ep, 4, false, true) {
			t.Fatal("a second punch burst escaped cooldown")
		}
	})
}

func TestConcurrentHandshakeFanoutSharesCandidateBudget(t *testing.T) {
	for _, proto := range []types.TransportProto{types.ProtoHY2, types.ProtoTCP, types.ProtoAnyTLS} {
		t.Run(string(proto), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := NewSelector()
				peer := types.PublicKey{1}
				ep := types.Endpoint{Proto: proto, Addr: "192.0.2.1:443"}
				var wg sync.WaitGroup
				var admitted atomic.Int32
				for i := range 32 {
					wg.Go(func() {
						ok := false
						if i%2 == 0 {
							ok = s.AllowCandidateFanout(peer, ep)
						} else {
							ok = s.BeginCandidateProbe(peer, ep, uint64(i+1), false, true)
						}
						if ok {
							admitted.Add(1)
						}
					})
				}
				wg.Wait()
				if admitted.Load() != 1 {
					t.Fatalf("concurrent startup admitted %d handshakes", admitted.Load())
				}
				time.Sleep(time.Second)
				if s.AllowCandidateFanout(peer, ep) || !s.BeginCandidateProbe(peer, ep, 100, false, true) {
					t.Fatal("first retry must belong to discovery")
				}
				time.Sleep(2 * time.Second)
				if s.AllowCandidateFanout(peer, ep) || s.BeginCandidateProbe(peer, ep, 101, false, true) {
					t.Fatal("non-UDP carrier used the UDP punch window")
				}
			})
		})
	}
}

func TestUnchangedLargeMapPreservesCandidateRetries(t *testing.T) {
	s := NewSelector()
	key := types.PublicKey{1}
	var eps []types.Endpoint
	for i := 1; i <= 2*MaxCandidatesPerPeer; i++ {
		eps = append(eps, types.Endpoint{Proto: types.ProtoHY2, Addr: fmt.Sprintf("192.0.2.%d:443", i)})
	}
	s.SyncCandidates(key, eps)
	selected := s.AllCandidates(key)
	for i, ep := range selected {
		s.BeginCandidateProbe(key, ep, uint64(i+1), false, false)
	}
	s.SyncCandidates(key, eps)
	for _, ep := range selected {
		if s.AllowCandidateFanout(key, ep) {
			t.Fatalf("unchanged map evicted cooling %v", ep)
		}
	}
}

func TestStaleTCPDisconnectKeepsStandbyCooldown(t *testing.T) {
	s := NewSelector()
	key := types.PublicKey{1}
	tcp := types.Endpoint{Proto: types.ProtoTCP, Addr: "192.0.2.5:443"}
	hy2 := types.Endpoint{Proto: types.ProtoHY2, Addr: tcp.Addr}
	s.BeginCandidateProbe(key, tcp, 1, false, false)
	if _, ok, _ := s.ValidateAndRecordProbeRxExact(key, tcp, 1, 12, time.Minute); !ok {
		t.Fatal("TCP verification failed")
	}
	s.BeginCandidateProbe(key, hy2, 2, false, false)
	if s.RecordTCPConnectionFailure(key, TCPPath{tcp, 11}) || s.AllowCandidateFanout(key, hy2) {
		t.Fatal("stale failure woke candidate")
	}
	if !s.RecordTCPConnectionFailure(key, TCPPath{tcp, 12}) || !s.AllowCandidateFanout(key, hy2) {
		t.Fatal("active TCP failure did not wake candidate")
	}
}
