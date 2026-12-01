//go:build windows

package tun

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/underlay"
)

func TestWindowsSyncNetworkInstallsCaptureRoutesWhenDNSGuardFails(t *testing.T) {
	installed := make(map[netip.Prefix]bool)
	dnsGuardErr := errors.New("wfp engine unavailable")
	var guardOpened, guardClosed int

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

	// Once WFP DNS guard recovers, retrying SyncNetwork activates the guard cleanly.
	dnsGuardErr = nil
	if err := dev.SyncNetwork(plan); err != nil {
		t.Fatalf("recovery SyncNetwork failed: %v", err)
	}
	if guardOpened != 1 {
		t.Fatalf("guardOpened = %d, want 1", guardOpened)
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
