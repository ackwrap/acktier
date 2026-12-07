package nat

import (
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

func TestStableCenterSTUNAndBehaviorBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := NewDetector()
		d.SetSTUNServers("192.0.2.1:3478", "192.0.2.2:3478")
		mapped := netip.MustParseAddrPort("198.51.100.1:41641")
		report := types.ClassifyNAT(types.NATMappingUnchanged, "")
		rounds, behavior := 0, 0
		for range 40 {
			targets := d.BeginSTUNRound(time.Now(), false)
			if targets[0].Address != "" {
				rounds++
				for _, target := range targets {
					server := netip.MustParseAddrPort(target.Address)
					d.RecordObservation(target, server, mapped, time.Millisecond, nil, 0)
					target.Protocol = STUNProtoRFC5389
					d.RecordObservation(target, server, mapped, time.Millisecond, nil, 0)
				}
			}
			if p, _ := d.BeginBehaviorProbe(false); p != nil {
				behavior++
				d.FinishBehaviorProbe(p, report)
			}
			time.Sleep(15 * time.Second)
		}
		if rounds != 11 || behavior != 5 {
			t.Fatalf("10m: STUN rounds=%d behavior rounds=%d", rounds, behavior)
		}
		if d.BeginSTUNRound(time.Now(), false)[0].Address != "" {
			t.Fatal("stable round not gated")
		}
		d.NotePunchDemand(time.Now())
		if d.BeginSTUNRound(time.Now(), false)[0].Address == "" {
			t.Fatal("punch demand did not restore fast STUN")
		}
		time.Sleep(time.Minute)
		target := d.BeginSTUNRound(time.Now(), true)[0]
		d.RecordObservation(target, netip.MustParseAddrPort(target.Address), netip.MustParseAddrPort("198.51.100.1:52000"), time.Millisecond, nil, 0)
		time.Sleep(15 * time.Second)
		if d.BeginSTUNRound(time.Now(), false)[0].Address == "" {
			t.Fatal("new mapping inherited the stable interval")
		}
		d.ResetObservations()
		if d.BeginSTUNRound(time.Now(), false)[0].Address == "" {
			t.Fatal("roaming did not reopen STUN")
		}
		if p, _ := d.BeginBehaviorProbe(false); p == nil {
			t.Fatal("roaming did not reopen NAT behavior")
		} else {
			d.FinishBehaviorProbe(p, report)
		}
	})
}
