package nat

import (
	"net/netip"
	"testing"
	"time"
)

func TestFreshAlternateReplacesExpiredPrimary(t *testing.T) {
	d := NewDetector()
	d.SetSTUNServers("first:3478", "second:3478")
	targets := d.STUNTargets()
	d.RecordObservation(targets[0], netip.MustParseAddrPort("203.0.113.1:3478"), netip.MustParseAddrPort("198.51.100.8:42000"), time.Millisecond, nil, 0)
	d.observedPrimary.observedAt = time.Now().Add(-2 * publicSTUNRefreshTTL)
	fresh := netip.MustParseAddrPort("198.51.100.8:52000")
	d.RecordObservation(targets[1], netip.MustParseAddrPort("203.0.113.2:3478"), fresh, time.Millisecond, nil, 0)
	if kind, _, wan, _ := d.Snapshot(); wan != fresh.String() || kind != KindUnknown {
		t.Fatalf("obsolete primary still affects WAN or NAT type: %s %s", wan, kind)
	}
}
