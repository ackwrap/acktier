package nat

import (
	"net/netip"
	"testing"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

func TestFreshAlternateReplacesExpiredPrimary(t *testing.T) {
	d := NewDetector()
	d.SetSTUNServers("first:3478", "second:3478")
	targets := d.STUNTargets()
	d.RecordObservation(targets[0], netip.MustParseAddrPort("203.0.113.1:3478"), netip.MustParseAddrPort("198.51.100.8:42000"), time.Millisecond, nil, 0)
	d.v4.primary.observedAt = time.Now().Add(-2 * publicSTUNRefreshTTL)
	fresh := netip.MustParseAddrPort("198.51.100.8:52000")
	d.RecordObservation(targets[1], netip.MustParseAddrPort("203.0.113.2:3478"), fresh, time.Millisecond, nil, 0)
	if kind, _, wan, _ := d.Snapshot(); wan != fresh.String() || kind != KindUnknown {
		t.Fatalf("obsolete primary still affects WAN or NAT type: %s %s", wan, kind)
	}
}

func TestIPv6ObservationDoesNotDisplaceIPv4NAT(t *testing.T) {
	d := NewDetector()
	d.SetSTUNServers("first:3478", "second:3478")
	targets := d.STUNTargets()
	server6 := netip.MustParseAddrPort("[2001:db8::20]:3478")
	local6 := netip.MustParseAddrPort("[2001:db8::1]:51820")
	localIPs := []netip.Addr{local6.Addr(), netip.MustParseAddr("192.168.1.2")}
	server4 := netip.MustParseAddrPort("203.0.113.1:3478")
	wan4 := netip.MustParseAddrPort("198.51.100.5:42000")
	d.RecordObservation(targets[0], server6, local6, time.Millisecond, localIPs, 51820)
	d.RecordObservation(targets[1], server4, wan4, time.Millisecond, localIPs, 51820)
	if got := d.MappedEndpoints(); got != [2]netip.AddrPort{wan4, local6} {
		t.Errorf("advertised mappings = %v, want both IPv4 and IPv6", got)
	}
	if s := d.FullSummary("", ""); s.PublicUDPAddr != wan4.String() || s.Mapping != types.NATMappingSingleEndpoint {
		t.Errorf("mixed-family observations hid the IPv4 mapping: %+v", s)
	}
	d.RecordObservation(targets[0], netip.MustParseAddrPort("203.0.113.2:3478"),
		netip.AddrPortFrom(wan4.Addr(), 41996), time.Millisecond, localIPs, 51820)
	d.RecordObservation(targets[0], server6, local6, time.Millisecond, localIPs, 51820)
	if kind, step, _, _ := d.Snapshot(); kind != KindSymmetric || step != 4 {
		t.Errorf("IPv6 replaced an IPv4 NAT measurement: kind=%v step=%v", kind, step)
	}
	// A peer at the same IP as the direct STUN observer adds no new evidence.
	// Evicting the stale IPv4 pair must still switch both WAN and kind to IPv6.
	d.v4.primary.observedAt = time.Now().Add(-2 * publicSTUNRefreshTTL)
	d.v4.alternate.observedAt = d.v4.primary.observedAt
	d.RecordPeerObservation(server6, local6, localIPs, 51820)
	if kind, step, wan, _ := d.Snapshot(); kind != KindPublic || step != 0 || wan != local6.String() {
		t.Errorf("expired IPv4 classification: kind=%v step=%v WAN=%v", kind, step, wan)
	}
}

func TestManualSTUNRoundSharesPublicRetryBudget(t *testing.T) {
	d := NewDetector()
	d.SetPublicSTUNFallback(true, []byte("test"), []string{"192.0.2.1:3478"})
	now := time.Now()
	target := d.BeginSTUNRound(now, false)[0]
	d.RecordObservation(target, netip.MustParseAddrPort(target.Address), netip.MustParseAddrPort("198.51.100.2:50000"), time.Millisecond, nil, 0)
	if d.BeginSTUNRound(now.Add(publicSTUNMinRetry-time.Millisecond), true)[0].Address != "" {
		t.Fatal("manual NetCheck bypassed retry budget")
	}
	next := now.Add(publicSTUNMinRetry)
	if d.BeginSTUNRound(next, false)[0].Address != "" {
		t.Fatal("scheduled probe bypassed steady-state TTL")
	}
	const calls = 8
	start, results := make(chan struct{}), make(chan bool, calls)
	for range calls {
		go func() {
			<-start
			results <- d.BeginSTUNRound(next, true)[0].Address != ""
		}()
	}
	close(start)
	permitted := 0
	for range calls {
		if <-results {
			permitted++
		}
	}
	if permitted != 1 {
		t.Fatalf("concurrent NetChecks reserved %d public STUN rounds, want one", permitted)
	}
}
