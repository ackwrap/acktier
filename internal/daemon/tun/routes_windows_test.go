//go:build windows

package tun

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestWindowsSyncNetworkInstallsCaptureRoutesWhenDNSGuardFails(t *testing.T) {
	installed := make(map[netip.Prefix]bool)
	dnsGuardErr := errors.New("wfp engine unavailable")
	var guardOpened, guardClosed, fallbackOpened, fallbackClosed int

	dev := &windowsTUN{
		name: "acktier-win-test",
		openDNSGuard: func(uint64) (uintptr, error) {
			if dnsGuardErr != nil {
				return 0, dnsGuardErr
			}
			guardOpened++
			return 0x1234, nil
		},
		closeDNSGuard: func(uintptr) error {
			guardClosed++
			return nil
		},
		openFallbackDNSGuard: func(types.Overlay) error {
			fallbackOpened++
			return nil
		},
		closeFallbackDNSGuard: func() error {
			fallbackClosed++
			return nil
		},
		addRouteFn: func(p netip.Prefix, _ netip.Addr, _ uint32) error {
			installed[p] = true
			return nil
		},
		deleteRouteFn: func(p netip.Prefix, _ netip.Addr) error {
			delete(installed, p)
			return nil
		},
	}

	lanPrefix := netip.MustParsePrefix("192.168.50.0/24")
	plan := RoutePlan{
		Exit:     true,
		AllowLAN: true,
		Physical: []underlay.Route{{Prefix: lanPrefix}},
	}
	err := dev.SyncNetwork(plan)
	if !errors.Is(err, dnsGuardErr) {
		t.Fatalf("SyncNetwork error = %v, want %v", err, dnsGuardErr)
	}
	if fallbackOpened != 1 {
		t.Fatalf("expected Windows Firewall fallback DNS guard to activate on WFP failure, got %d", fallbackOpened)
	}

	// Even though WFP DNS guard failed (and AllowLAN was requested), all fail-closed
	// capture routes must be installed WITHOUT LAN exclusions so physical-link DNS
	// cannot leak.
	failClosedRoutes := captureRoutes(RoutePlan{Exit: true, AllowLAN: false})
	if len(failClosedRoutes) == 0 {
		t.Fatal("expected non-empty captureRoutes for Exit=true")
	}
	for p := range failClosedRoutes {
		if !installed[p] {
			t.Fatalf("missing fail-closed capture route %s after DNS guard failure", p)
		}
	}
	// Verify the LAN prefix itself is NOT excluded (i.e. full 0.0.0.0/1 + 128.0.0.0/1 remain intact).
	if !installed[netip.MustParsePrefix("128.0.0.0/1")] || !installed[netip.MustParsePrefix("0.0.0.0/1")] {
		t.Fatalf("expected full IPv4 fail-closed capture without LAN holes, got %v", installed)
	}

	// Once WFP DNS guard recovers, retrying SyncNetwork activates WFP and removes the fallback guard.
	dnsGuardErr = nil
	if err := dev.SyncNetwork(plan); err != nil {
		t.Fatalf("recovery SyncNetwork failed: %v", err)
	}
	if guardOpened != 1 || fallbackClosed != 1 {
		t.Fatalf("guardOpened=%d fallbackClosed=%d, want 1 and 1", guardOpened, fallbackClosed)
	}

	// Disabling exit removes capture routes and closes the DNS guard.
	if err := dev.SyncRoutes(nil); err != nil {
		t.Fatalf("SyncRoutes(nil) failed: %v", err)
	}
	if len(installed) != 0 {
		t.Fatalf("expected all capture routes removed, still installed: %v", installed)
	}
	if guardClosed != 1 {
		t.Fatalf("guardClosed = %d, want 1", guardClosed)
	}
}

func TestFallbackDNSBlockRangesExcludeLoopbackAndOverlayResolvers(t *testing.T) {
	ov := types.Overlay{
		IPv4Pool: netip.MustParsePrefix("10.77.77.0/24"),
		IPv6Pool: netip.MustParsePrefix("fd7a:115c:a1e0:77::/64"),
	}
	dns4, dns6 := ov.DNSAddrs()
	ranges := fallbackDNSBlockRanges(ov)

	contains := func(ip netip.Addr) bool {
		for _, r := range ranges {
			if r.Contains(ip) {
				return true
			}
		}
		return false
	}
	if contains(netip.MustParseAddr("127.0.0.1")) || contains(netip.MustParseAddr("::1")) {
		t.Fatal("fallback DNS block ranges must exclude loopback")
	}
	if contains(dns4) || contains(dns6) {
		t.Fatalf("fallback DNS block ranges must exclude overlay resolvers (%s, %s)", dns4, dns6)
	}
	for _, mustBlock := range []string{"8.8.8.8", "1.1.1.1", "192.168.1.1", "2001:4860:4860::8888", "fe80::1"} {
		if !contains(netip.MustParseAddr(mustBlock)) {
			t.Fatalf("expected fallback DNS block ranges to block %s", mustBlock)
		}
	}
}
