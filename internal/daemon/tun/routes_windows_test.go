//go:build windows

package tun

import (
	"errors"
	"net/netip"
	"testing"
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

	plan := RoutePlan{Exit: true}
	err := dev.SyncNetwork(plan)
	if !errors.Is(err, dnsGuardErr) {
		t.Fatalf("SyncNetwork error = %v, want %v", err, dnsGuardErr)
	}

	// Even though WFP DNS guard failed, every fail-closed capture route must be installed.
	wantRoutes := captureRoutes(plan)
	if len(wantRoutes) == 0 {
		t.Fatal("expected non-empty captureRoutes for Exit=true")
	}
	for p := range wantRoutes {
		if !installed[p] {
			t.Fatalf("missing fail-closed capture route %s after DNS guard failure", p)
		}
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
