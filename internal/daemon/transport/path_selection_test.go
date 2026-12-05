package transport

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

func TestPathMeasurementsIgnoreVerificationAndUnsentProbes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewSelector()
		peer := types.PublicKey{1}
		udp := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.1:15662"}
		tcp := types.Endpoint{Proto: types.ProtoTCP, Addr: udp.Addr}
		measurePathReply(t, s, peer, udp, 1, 30*time.Millisecond)

		if !s.BeginProbe(peer, udp, 2, false) {
			t.Fatal("verification should not wait for the measurement interval")
		}
		s.FinishProbe(peer, udp, 2, true)
		time.Sleep(pathMeasurementInterval)
		if _, ok, exact := s.ValidateAndRecordProbeRxExact(peer, udp, 2, 0, time.Second); !ok || !exact {
			t.Fatal("verification probe must still accept an authenticated reply")
		}
		for id := uint64(3); id < 23; id++ {
			if !s.BeginProbe(peer, udp, id, false) {
				t.Fatal("could not record a diagnostic probe")
			}
			s.FinishProbe(peer, udp, id, true)
		}

		if !s.BeginProbe(peer, udp, 23, true) || s.BeginProbe(peer, udp, 24, true) ||
			!s.BeginProbe(peer, tcp, 24, true) {
			t.Fatal("measurements must be paced independently per transport endpoint")
		}
		s.FinishProbe(peer, tcp, 24, false)
		time.Sleep(pathMeasurementInterval)
		if q, ok := s.EndpointQuality(peer, udp); !ok || q.ObservedRTTMillis != 30 || q.JitterMillis != 0 || !q.HasLossSample || q.LossRate != 0 {
			t.Fatalf("verification or an in-progress send affected the score: %+v (%t)", q, ok)
		}
		s.FinishProbe(peer, udp, 23, false)
		if _, ok, _ := s.ValidateAndRecordProbeRxExact(peer, udp, 23, 0, time.Second); ok {
			t.Fatal("a cancelled probe must not validate a later reply")
		}
		if !s.BeginProbe(peer, udp, 25, true) {
			t.Fatal("measurement was still paced after the interval")
		}
		s.FinishProbe(peer, udp, 25, true)
		time.Sleep(pathMeasurementInterval)
		if q, ok := s.EndpointQuality(peer, udp); !ok || q.LossRate != .5 {
			t.Fatalf("want one timeout and one reply in the scoring window; got %+v (%t)", q, ok)
		}
		for id := uint64(26); id < 40; id++ {
			measurePathReply(t, s, peer, udp, id, 30*time.Millisecond)
			time.Sleep(pathMeasurementInterval)
		}
		if !s.BeginProbe(peer, udp, 40, true) {
			t.Fatal("could not begin a probe with a full measurement history")
		}
		s.FinishProbe(peer, udp, 40, false)
		if q, ok := s.EndpointQuality(peer, udp); !ok || q.LossRate != 1.0/16 {
			t.Fatalf("cancelled send displaced a confirmed sample: %+v (%t)", q, ok)
		}
	})
}

func TestReboundProbeVerifiesWithoutScoringEitherEndpoint(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewSelector()
		peer := types.PublicKey{1}
		probed := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.1:15662"}
		observed := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.1:30000"}
		s.RecordRx(peer, probed, 30*time.Millisecond)
		for id := uint64(1); id <= 2; id++ {
			if !s.BeginProbe(peer, probed, id, true) {
				t.Fatal("could not begin probe")
			}
			s.FinishProbe(peer, probed, id, true)
			time.Sleep(pathMeasurementInterval)
		}
		if _, ok, exact := s.ValidateAndRecordProbeRxExact(peer, observed, 2, 0, time.Second); !ok || exact {
			t.Fatal("translated reply did not verify the observed endpoint")
		}
		if q, ok := s.EndpointQuality(peer, probed); !ok || q.RTTMillis != 30 || q.LossRate != 1 {
			t.Fatalf("translated reply counted toward the original endpoint: %+v (%t)", q, ok)
		}
		if _, ok, _ := s.ValidateAndRecordProbeRxExact(peer, observed, 2, 0, time.Second); ok {
			t.Fatal("accepted a replay of the translated reply")
		}
		if q, ok := s.EndpointQuality(peer, observed); !ok || q.HasLossSample {
			t.Fatalf("observed endpoint was not usable: %+v (%t)", q, ok)
		}
	})
}

func TestPreferredPathNeedsNewWinningMeasurements(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewSelector()
		peer := types.PublicKey{1}
		tcp := types.Endpoint{Proto: types.ProtoTCP, Addr: "192.0.2.1:15662"}
		udp := types.Endpoint{Proto: types.ProtoUDP, Addr: tcp.Addr}
		s.RecordRx(peer, tcp, 150*time.Millisecond)
		requirePreferredPath(t, s, peer, tcp)
		s.RecordRx(peer, udp, 149*time.Millisecond)
		for id := uint64(1); id <= 3; id++ {
			measurePathReply(t, s, peer, udp, id, 149*time.Millisecond)
			requirePreferredPath(t, s, peer, tcp)
			time.Sleep(pathMeasurementInterval)
		}

		// A clearly better score still needs confirmation from this endpoint.
		fast := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.1:15663"}
		measurePathReply(t, s, peer, fast, 4, 85*time.Millisecond)
		for range 20 {
			requirePreferredPath(t, s, peer, tcp)
		}
		measurePathReply(t, s, peer, tcp, 5, 150*time.Millisecond)
		requirePreferredPath(t, s, peer, tcp)
		time.Sleep(pathMeasurementInterval)
		measurePathReply(t, s, peer, fast, 6, 85*time.Millisecond)
		requirePreferredPath(t, s, peer, fast)

		s.RecordTx(peer, fast)
		time.Sleep(DefaultBlackholeTimeout)
		if preferred, ok := s.BestQuality(peer); !ok || preferred.Endpoint == fast {
			t.Fatalf("blackhole must bypass the switch threshold: %+v (%t)", preferred, ok)
		}
	})
}

func TestReliableTCPBeatsLowerRTTUDP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewSelector()
		peer := types.PublicKey{1}
		udp := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.1:15662"}
		tcp := types.Endpoint{Proto: types.ProtoTCP, Addr: udp.Addr}
		s.RecordRx(peer, udp, 128*time.Millisecond)
		requirePreferredPath(t, s, peer, udp)
		s.RecordRx(peer, tcp, 155*time.Millisecond)

		for id := uint64(1); id <= 12; id++ {
			if id%4 == 0 {
				if !s.BeginProbe(peer, udp, id, true) {
					t.Fatal("could not measure UDP")
				}
				s.FinishProbe(peer, udp, id, true)
			} else {
				measurePathReply(t, s, peer, udp, id, 128*time.Millisecond)
			}
			time.Sleep(pathMeasurementInterval)
		}
		if q, ok := s.EndpointQuality(peer, udp); !ok || q.LossRate != .25 {
			t.Fatalf("want 25%% UDP timeouts, got %+v (%t)", q, ok)
		}
		measurePathReply(t, s, peer, tcp, 13, 155*time.Millisecond)
		requirePreferredPath(t, s, peer, udp)
		time.Sleep(pathMeasurementInterval)
		measurePathReply(t, s, peer, tcp, 14, 155*time.Millisecond)
		requirePreferredPath(t, s, peer, tcp)
	})
}

func TestDegradedPathSchedulesMeasuredChallenger(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewSelector()
		peer := types.PublicKey{1}
		udp := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.1:15662"}
		tcp := types.Endpoint{Proto: types.ProtoTCP, Addr: udp.Addr}
		measurePathReply(t, s, peer, udp, 1, 35*time.Millisecond)
		requirePreferredPath(t, s, peer, udp)
		s.RecordRx(peer, tcp, 38*time.Millisecond)
		time.Sleep(pathMeasurementInterval)
		if s.BeginProbe(peer, udp, 2, true) {
			s.FinishProbe(peer, udp, 2, true)
		} else {
			t.Fatal("could not measure the selected UDP path")
		}
		time.Sleep(probeLossGrace)
		if _, ok := s.DegradedPathChallenger(peer); ok {
			t.Fatal("unmeasured TCP was treated as a proven alternative")
		}
		measurePathReply(t, s, peer, tcp, 3, 38*time.Millisecond)
		if pair, ok := s.DegradedPathChallenger(peer); !ok || pair != [2]types.Endpoint{udp, tcp} {
			t.Fatalf("degraded UDP did not schedule its proven TCP alternative: %v", pair)
		}
		requirePreferredPath(t, s, peer, udp)
		time.Sleep(pathMeasurementInterval)
		measurePathReply(t, s, peer, tcp, 4, 38*time.Millisecond)
		requirePreferredPath(t, s, peer, tcp)
		if _, ok := s.DegradedPathChallenger(peer); ok {
			t.Fatal("healthy TCP continued degraded-path measurements")
		}
	})
}

func measurePathReply(t *testing.T, s *Selector, peer types.PublicKey, ep types.Endpoint, id uint64, rtt time.Duration) {
	t.Helper()
	if !s.BeginProbe(peer, ep, id, true) {
		t.Fatalf("could not measure %v", ep)
	}
	time.Sleep(rtt)
	if _, ok, exact := s.ValidateAndRecordProbeRxExact(peer, ep, id, 0, time.Second); !ok || !exact {
		t.Fatalf("did not accept a measured reply from %v", ep)
	}
	s.FinishProbe(peer, ep, id, true)
}

func requirePreferredPath(t *testing.T, s *Selector, peer types.PublicKey, want types.Endpoint) {
	t.Helper()
	if got, ok := s.BestQuality(peer); !ok || got.Endpoint != want {
		t.Fatalf("preferred %v (%t), want %v", got.Endpoint, ok, want)
	}
}
