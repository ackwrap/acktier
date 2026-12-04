package transport

import (
	"math"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

func TestSmallProbeSuccessDoesNotHidePoorBulkDelivery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewSelector()
		peer := types.PublicKey{1}
		udp := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.1:15662"}
		tcp := types.Endpoint{Proto: types.ProtoTCP, Addr: udp.Addr}
		report := PathDeliveryReport{Epoch: 1}
		measure := func(id uint64, recv uint64) {
			t.Helper()
			report.Bytes = recv
			if !s.BeginProbe(peer, udp, id, true) {
				t.Fatal("could not send measurement")
			}
			s.FinishProbe(peer, udp, id, true)
			time.Sleep(30 * time.Millisecond)
			if _, valid, exact := s.ValidateProbeDelivery(peer, udp, id, 0, time.Second, report); !valid || !exact {
				t.Fatal("could not verify measurement")
			}
		}
		measure(1, 0)
		requirePreferredPath(t, s, peer, udp)
		measurePathReply(t, s, peer, tcp, 2, 48*time.Millisecond)
		time.Sleep(15 * time.Second)
		measure(3, 0)
		q, _ := s.EndpointQuality(peer, udp)
		if q.Delivery != (types.PathDelivery{}) || q.RoutingLossRate() != 0 {
			t.Fatalf("idle path acquired a throughput penalty: %+v", q)
		}
		s.RecordPathTraffic(peer, udp, 30_000_000, 0)
		time.Sleep(15 * time.Second)
		measure(4, 3_000_000)
		q, _ = s.EndpointQuality(peer, udp)
		if q.LossRate != 0 || q.Delivery.Gap != .90 ||
			math.Abs(q.Delivery.SentMbps-16) > .1 || math.Abs(q.Delivery.DeliveredMbps-1.6) > .01 {
			t.Fatalf("expected ~16 Mbps sent, ~1.6 Mbps delivered, and no probe loss: %+v", q)
		}
		if pair, ok := s.DegradedPathChallenger(peer); !ok || pair != [2]types.Endpoint{udp, tcp} {
			t.Fatalf("poor delivery did not trigger a TCP recheck: %v", pair)
		}
		measurePathReply(t, s, peer, tcp, 5, 48*time.Millisecond)
		requirePreferredPath(t, s, peer, udp)
		time.Sleep(pathMeasurementInterval)
		measurePathReply(t, s, peer, tcp, 6, 48*time.Millisecond)
		requirePreferredPath(t, s, peer, tcp)
	})
}
