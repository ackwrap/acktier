package engine

import (
	"testing"
	"time"
)

func TestPeerProbeBudgetLeavesRoomForMeasurements(t *testing.T) {
	var window peerProbeWindow
	now := time.Unix(1700000000, 0)
	for range peerVerificationProbeLimit {
		if !window.allow(now, false) {
			t.Fatal("verification burst was limited too early")
		}
	}
	if window.allow(now, false) {
		t.Fatal("verification burst used the measured probe budget")
	}
	for range peerOutboundProbeLimit - peerVerificationProbeLimit {
		if !window.allow(now, true) {
			t.Fatal("verification burst starved a measured probe")
		}
	}
	if window.allow(now.Add(peerProbePeriod-time.Nanosecond), true) {
		t.Fatal("budget reset before a full rolling window passed")
	}
	if !window.allow(now.Add(peerProbePeriod), false) {
		t.Fatal("probe budget did not replenish")
	}
}
