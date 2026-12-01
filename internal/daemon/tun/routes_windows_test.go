//go:build windows

package tun

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/underlay"
)

func TestWindowsSyncNetworkInstallsCaptureRoutesAndInterfaceScopedFallbackWhenDNSGuardFails(t *testing.T) {
	installed := make(map[netip.Prefix]bool)
	dnsGuardErr := errors.New("wfp engine unavailable")
	var guardOpened, guardClosed, fallbackOpened, fallbackClosed int
	var fallbackIface string

	dev := &windowsTUN{
		name: "acktier-win-test",
		detectFallbackDNSGuard: func() (bool, error) {
			return false, nil
		},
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
		openFallbackDNSGuard: func(tunIface string) error {
			fallbackOpened++
			fallbackIface = tunIface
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

	lanPrefix := netip.MustParsePrefix("10.77.77.0/24") // Deliberately overlaps virtual DNS range.
	plan := RoutePlan{
		Exit:     true,
		AllowLAN: true,
		Physical: []underlay.Route{{Prefix: lanPrefix}},
	}
	err := dev.SyncNetwork(plan)
	if !errors.Is(err, dnsGuardErr) {
		t.Fatalf("SyncNetwork error = %v, want %v", err, dnsGuardErr)
	}
	degraded, allowsUnderlay := IsDegradedDNSGuardOnly(err)
	if !degraded || allowsUnderlay {
		t.Fatalf("IsDegradedDNSGuardOnly = (%v, %v), want (true, false)", degraded, allowsUnderlay)
	}
	if fallbackOpened != 1 || fallbackIface != "acktier-win-test" {
		t.Fatalf("fallbackOpened=%d fallbackIface=%q, want 1 and acktier-win-test", fallbackOpened, fallbackIface)
	}
	if !strings.Contains(installFallbackDNSScript, "-InterfaceAlias $phys") || strings.Contains(installFallbackDNSScript, "-RemoteAddress") {
		t.Fatal("Windows fallback DNS script must scope strictly by physical InterfaceAlias with no RemoteAddress exemption")
	}

	// Capture routes must be installed WITHOUT LAN holes.
	failClosedRoutes := captureRoutes(RoutePlan{Exit: true, AllowLAN: false})
	for p := range failClosedRoutes {
		if !installed[p] {
			t.Fatalf("missing fail-closed capture route %s after DNS guard failure", p)
		}
	}

	// Once WFP recovers, fallback is removed cleanly.
	dnsGuardErr = nil
	if err := dev.SyncNetwork(plan); err != nil {
		t.Fatalf("recovery SyncNetwork failed: %v", err)
	}
	if guardOpened != 1 || fallbackClosed != 1 {
		t.Fatalf("guardOpened=%d fallbackClosed=%d, want 1 and 1", guardOpened, fallbackClosed)
	}

	if err := dev.SyncRoutes(nil); err != nil {
		t.Fatalf("SyncRoutes(nil) failed: %v", err)
	}
	if len(installed) != 0 || guardClosed != 1 {
		t.Fatalf("expected cleanup: installed=%v guardClosed=%d", installed, guardClosed)
	}
}

func TestWindowsFallbackDNSGuardCrashRecoveryAndDeleteFailureRetention(t *testing.T) {
	deleteErr := errors.New("firewall service busy")
	deleteCalls := 0

	dev := &windowsTUN{
		name: "acktier-win-recover",
		detectFallbackDNSGuard: func() (bool, error) {
			return true, nil // Simulate owned fallback rules surviving a daemon crash.
		},
		closeFallbackDNSGuard: func() error {
			deleteCalls++
			return deleteErr
		},
		addRouteFn:    func(netip.Prefix, netip.Addr, uint32) error { return nil },
		deleteRouteFn: func(netip.Prefix, netip.Addr) error { return nil },
	}

	// First SyncRoutes(nil) claims the crashed rules as dirty (not active) and tries to remove them; deletion fails.
	if err := dev.SyncRoutes(nil); !errors.Is(err, deleteErr) {
		t.Fatalf("expected delete error on failed cleanup, got %v", err)
	}
	if !dev.dnsFallbackDirty || dev.dnsFallbackActive {
		t.Fatalf("expected dirty=true active=false when fallback deletion fails, got dirty=%v active=%v", dev.dnsFallbackDirty, dev.dnsFallbackActive)
	}

	// Once firewall service recovers, second SyncRoutes(nil) removes the claimed rules and clears state.
	deleteErr = nil
	if err := dev.SyncRoutes(nil); err != nil {
		t.Fatalf("retry SyncRoutes(nil) failed: %v", err)
	}
	if dev.dnsFallbackDirty || dev.dnsFallbackActive || deleteCalls != 2 {
		t.Fatalf("expected fallback cleared after 2 delete attempts, dirty=%v active=%v calls=%d", dev.dnsFallbackDirty, dev.dnsFallbackActive, deleteCalls)
	}

	// Partial install failure must mark dirty=true, active=false so disable cleans up any leftover rule.
	dev.openDNSGuard = func(uint64) (uintptr, error) { return 0, errors.New("wfp unavailable") }
	dev.openFallbackDNSGuard = func(string) error { return errors.New("tcp rule failed after udp rule") }
	if err := dev.SyncNetwork(RoutePlan{Exit: true}); err == nil {
		t.Fatal("expected error when both WFP and fallback fail")
	} else if degraded, _ := IsDegradedDNSGuardOnly(err); degraded {
		t.Fatal("partial fallback failure must not be treated as degraded-only")
	}
	if !dev.dnsFallbackDirty || dev.dnsFallbackActive {
		t.Fatalf("expected dirty=true active=false after partial install failure, got dirty=%v active=%v", dev.dnsFallbackDirty, dev.dnsFallbackActive)
	}
	if err := dev.SyncRoutes(nil); err != nil {
		t.Fatalf("cleanup after partial install failed: %v", err)
	}
	if dev.dnsFallbackDirty || deleteCalls != 3 {
		t.Fatalf("expected cleanup after partial install (3 calls), dirty=%v calls=%d", dev.dnsFallbackDirty, deleteCalls)
	}
}
