package transport

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestLosslessSlowPathLosesOnMeasuredRate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewSelector()
		peer := types.PublicKey{1}
		udp := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.1:15662"}
		tcp := types.Endpoint{Proto: types.ProtoTCP, Addr: udp.Addr}
		rtt := map[types.Endpoint]time.Duration{udp: 30 * time.Millisecond, tcp: 65 * time.Millisecond}
		for id, ep := range []types.Endpoint{udp, tcp} {
			if !s.BeginProbe(peer, ep, uint64(id+1), true) {
				t.Fatal("could not start ordinary probe")
			}
			time.Sleep(rtt[ep])
			report := PathDeliveryReport{Epoch: 1, HasSent: true}
			if _, ok, exact := s.ValidateProbeDelivery(peer, ep, uint64(id+1), 0, time.Second, report); !ok || !exact {
				t.Fatal("could not bind ordinary probe")
			}
		}
		requirePreferredPath(t, s, peer, udp)
		if got := s.LoadProbeEndpoints(peer); len(got) != 2 {
			t.Fatalf("want two comparable candidates, got %v", got)
		}
		for round := range 2 {
			for _, ep := range []types.Endpoint{udp, tcp} {
				id := uint64(10 + round)
				if !s.BeginPathLoad(peer, ep, id) {
					t.Fatal("could not start load probe")
				}
				span := 12 * time.Millisecond
				if ep == udp {
					span = 240 * time.Millisecond
				}
				time.Sleep(rtt[ep] + span)
				s.CompletePathLoad(peer, ep, id+100, 0, 0) // Unsolicited.
				s.CompletePathLoad(peer, ep, id, protocol.PathLoadFrames, span)
				s.CompletePathLoad(peer, ep, id, 0, 0) // Duplicate.
			}
			time.Sleep(PathLoadTimeout)
		}
		slow, _ := s.EndpointQuality(peer, udp)
		fast, _ := s.EndpointQuality(peer, tcp)
		if slow.RoutingLossRate() != 0 || fast.RoutingLossRate() != 0 ||
			slow.Load.Mbps >= 1 || slow.Load.Mbps <= 0 || fast.Load.Mbps < 10 ||
			fast.EffectiveCostMs >= slow.EffectiveCostMs {
			t.Fatalf("want a lossless but slow UDP path and faster TCP: %v / %v", slow, fast)
		}
		measurePathReply(t, s, peer, tcp, 20, rtt[tcp])
		requirePreferredPath(t, s, peer, udp)
		time.Sleep(pathMeasurementInterval)
		measurePathReply(t, s, peer, tcp, 21, rtt[tcp])
		requirePreferredPath(t, s, peer, tcp)
	})
}

func TestDownloadDeliveryDoesNotRequireUploadTraffic(t *testing.T) {
	var d pathDelivery
	start := time.Now()
	d.observe(start, 0, PathDeliveryReport{Epoch: 1, HasSent: true})
	d.received.Store(1_000_000)
	d.observe(start.Add(10*time.Second), 0, PathDeliveryReport{Epoch: 1, HasSent: true, Sent: 5_000_000})
	if d.reverse.Gap != .8 || d.reverse.DeliveredMbps != .8 || !d.validUntil.IsZero() {
		t.Fatalf("download and upload were not measured independently: download=%+v upload=%+v", d.reverse, d.quality)
	}
	d.observe(start.Add(11*time.Second), 0, PathDeliveryReport{Epoch: 2, HasSent: true})
	if !d.reverseUntil.IsZero() {
		t.Fatal("old download sample survived a remote counter reset")
	}
}

func TestLossTakesPriorityOverLowerDelayAndUnprovenCapacity(t *testing.T) {
	stable := PathQuality{
		Endpoint: types.Endpoint{Proto: types.ProtoTCP}, EffectiveCostMs: 333,
		Delivery: types.PathDelivery{SentMbps: 1, DeliveredMbps: 1},
	}
	standby := PathQuality{Endpoint: types.Endpoint{Proto: types.ProtoUDP}, EffectiveCostMs: 40}
	if clearlyBetterPath(standby, stable) {
		t.Fatal("idle standby replaced a proven loaded stream")
	}
	queued := stable
	queued.Endpoint.Proto = types.ProtoHY2
	queued.RTTMillis, queued.EffectiveCostMs = 610, 800
	if !clearlyBetterPath(standby, queued) {
		t.Fatal("a queued stream with no confirmed loss concealed much better verified paths")
	}
	standby.Load = types.PathLoad{Mbps: 11.4, Loss: .40}
	standby.EffectiveCostMs = 160
	if betterPath(standby, stable) || clearlyBetterPath(standby, stable) || !clearlyBetterPath(stable, standby) {
		t.Fatal("low delay overcame severe loss")
	}
	standby.Load.Loss = 0
	standby.EffectiveCostMs = 40
	if !clearlyBetterPath(standby, stable) {
		t.Fatal("healthy verified UDP should be eligible based on measured quality")
	}
}

func TestBlockedProbeDoesNotCountAsPacketLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewSelector()
		peer := types.PublicKey{1}
		hy2 := types.Endpoint{Proto: types.ProtoHY2, Addr: "192.0.2.1:15662"}
		other := types.Endpoint{Proto: types.ProtoTCP, Addr: hy2.Addr}
		measurePathReply(t, s, peer, hy2, 1, 35*time.Millisecond)
		requirePreferredPath(t, s, peer, hy2)
		measurePathReply(t, s, peer, other, 2, 84*time.Millisecond)
		if !s.BeginProbe(peer, hy2, 3, true) {
			time.Sleep(pathMeasurementInterval)
			if !s.BeginProbe(peer, hy2, 3, true) {
				t.Fatal("could not start probe")
			}
		}
		s.FinishProbe(peer, hy2, 3, false)
		s.RecordProbeBackpressure(peer, hy2)
		q, _ := s.EndpointQuality(peer, hy2)
		if q.LossRate != 0 || !q.probeBlocked {
			t.Fatalf("local stall was not separate from network loss: %v", q)
		}
		for id := uint64(4); id <= 5; id++ {
			time.Sleep(pathMeasurementInterval)
			measurePathReply(t, s, peer, other, id, 84*time.Millisecond)
		}
		requirePreferredPath(t, s, peer, other)
	})
}
