//go:build windows

package tun

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/underlay"
)

type fakeWinFirewallStore struct {
	mu          sync.Mutex
	rules       map[string]winFallbackRuleInfo
	aliveOwners map[string]bool
	adapters    []string
	installErr  error
	removeErr   error
	dropTCP     bool
	events      []string
}

func newFakeWinFirewallStore(adapters ...string) *fakeWinFirewallStore {
	return &fakeWinFirewallStore{
		rules:       make(map[string]winFallbackRuleInfo),
		aliveOwners: make(map[string]bool),
		adapters:    adapters,
	}
}

func (s *fakeWinFirewallStore) attach(d *windowsTUN, ownerID string) {
	d.dnsOwnerID = ownerID
	d.fallbackLockFn = func(fn func() error) error {
		return fn()
	}
	d.acquireOwnerFn = func(id string) (func(), error) {
		s.mu.Lock()
		s.aliveOwners[id] = true
		s.mu.Unlock()
		return func() {
			s.mu.Lock()
			delete(s.aliveOwners, id)
			s.mu.Unlock()
		}, nil
	}
	d.ownerAliveFn = func(id string) bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.aliveOwners[id]
	}
	d.listPhysicalAdaptersFn = func(string) ([]string, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		return slices.Clone(s.adapters), nil
	}
	d.listFallbackRulesFn = func() ([]winFallbackRuleInfo, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		out := make([]winFallbackRuleInfo, 0, len(s.rules))
		for _, r := range s.rules {
			out = append(out, r)
		}
		return out, nil
	}
	d.installFallbackGenFn = func(id string, gen uint64, adapters []string) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.events = append(s.events, fmt.Sprintf("install:%s:%d:%s", id, gen, strings.Join(adapters, ",")))
		if s.installErr != nil {
			return s.installErr
		}
		udpName := fmt.Sprintf("%s %s-%d", winFallbackDNSUDPPrefix, id, gen)
		tcpName := fmt.Sprintf("%s %s-%d", winFallbackDNSTCPPrefix, id, gen)
		desc := formatFallbackDescription(id, gen)
		s.rules[udpName] = winFallbackRuleInfo{
			DisplayName: udpName,
			Description: desc,
			OwnerID:     id,
			Gen:         fmt.Sprintf("%d", gen),
			Protocol:    "UDP",
			Interfaces:  slices.Clone(adapters),
		}
		if !s.dropTCP {
			s.rules[tcpName] = winFallbackRuleInfo{
				DisplayName: tcpName,
				Description: desc,
				OwnerID:     id,
				Gen:         fmt.Sprintf("%d", gen),
				Protocol:    "TCP",
				Interfaces:  slices.Clone(adapters),
			}
		}
		return nil
	}
	d.removeFallbackRulesFn = func(names []string) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.events = append(s.events, "remove:"+strings.Join(names, ","))
		if s.removeErr != nil {
			return s.removeErr
		}
		for _, n := range names {
			delete(s.rules, n)
		}
		return nil
	}
}

func TestWindowsSyncNetworkAdapterChangeReconcilesAddBeforeRemove(t *testing.T) {
	store := newFakeWinFirewallStore("Ethernet")
	installedRoutes := make(map[netip.Prefix]bool)
	dnsGuardErr := errors.New("wfp access denied")
	guardOpened, guardClosed := 0, 0

	dev := &windowsTUN{
		name: "acktier-win-test",
		luid: 42,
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
			installedRoutes[p] = true
			return nil
		},
		deleteRouteFn: func(p netip.Prefix, _ netip.Addr) error {
			delete(installedRoutes, p)
			return nil
		},
	}
	store.attach(dev, "daemon-A")

	plan := RoutePlan{
		Prefixes: []netip.Prefix{netip.MustParsePrefix("10.77.0.2/32")},
		Exit:     true,
		AllowLAN: true,
		Physical: []underlay.Route{{
			Prefix:    netip.MustParsePrefix("192.168.1.0/24"),
			Interface: 7,
		}},
	}
	err := dev.SyncNetwork(plan)
	if !errors.Is(err, dnsGuardErr) {
		t.Fatalf("SyncNetwork error = %v, want wrapped %v", err, dnsGuardErr)
	}
	degraded, allowsUnderlay := IsDegradedDNSGuardOnly(err)
	if !degraded || allowsUnderlay {
		t.Fatalf("IsDegradedDNSGuardOnly = (%v, %v), want (true, false)", degraded, allowsUnderlay)
	}
	if !strings.Contains(installFallbackGenScript, "-InterfaceAlias $phys") || strings.Contains(installFallbackGenScript, "-RemoteAddress") {
		t.Fatal("Windows fallback DNS script must scope strictly by physical InterfaceAlias with no RemoteAddress exemption")
	}

	// Capture routes must be installed WITHOUT LAN holes while degraded.
	for p := range captureRoutes(RoutePlan{Exit: true, AllowLAN: false}) {
		if !installedRoutes[p] {
			t.Fatalf("missing fail-closed capture route %s after DNS guard failure", p)
		}
	}

	// Plug in a new physical adapter ("USB-WiFi") and reconcile: must install gen 2 FIRST, then remove gen 1.
	store.events = nil
	store.adapters = []string{"Ethernet", "USB-WiFi"}
	err = dev.SyncNetwork(plan)
	if degraded, _ := IsDegradedDNSGuardOnly(err); !degraded {
		t.Fatalf("expected degraded ready after adapter reconcile, got %v", err)
	}
	if len(store.events) < 2 || !strings.HasPrefix(store.events[0], "install:daemon-A:2:") || !strings.HasPrefix(store.events[1], "remove:") {
		t.Fatalf("expected add-before-remove order on adapter change, got events=%v", store.events)
	}
	if len(store.rules) != 2 {
		t.Fatalf("expected exactly 2 gen-2 rules active after reconcile, got %d: %+v", len(store.rules), store.rules)
	}
	for _, r := range store.rules {
		if !adaptersEqualFold(r.Interfaces, []string{"Ethernet", "USB-WiFi"}) {
			t.Fatalf("rule %q interfaces=%v, want [Ethernet USB-WiFi]", r.DisplayName, r.Interfaces)
		}
	}

	// If verification sees incomplete rules (missing TCP), must NOT report degraded-ready.
	store.adapters = []string{"Ethernet", "USB-WiFi", "Thunderbolt"}
	store.dropTCP = true
	err = dev.SyncNetwork(plan)
	if err == nil {
		t.Fatal("expected verification error when TCP rule is missing")
	}
	if degraded, _ := IsDegradedDNSGuardOnly(err); degraded {
		t.Fatalf("incomplete fallback coverage must NOT report degraded-ready: %v", err)
	}
	if dev.dnsFallbackActive {
		t.Fatal("dnsFallbackActive must be false when coverage verification fails")
	}

	// Once WFP recovers, fallback is removed cleanly and primary guard takes over.
	store.dropTCP = false
	dnsGuardErr = nil
	if err := dev.SyncNetwork(plan); err != nil {
		t.Fatalf("recovery SyncNetwork failed: %v", err)
	}
	if guardOpened != 1 || len(store.rules) != 0 {
		t.Fatalf("guardOpened=%d remainingRules=%d, want 1 and 0", guardOpened, len(store.rules))
	}
	if err := dev.SyncRoutes(nil); err != nil {
		t.Fatalf("SyncRoutes(nil) failed: %v", err)
	}
	if len(installedRoutes) != 0 || guardClosed != 1 {
		t.Fatalf("expected cleanup: routes=%v guardClosed=%d", installedRoutes, guardClosed)
	}
}

func TestWindowsFallbackCrossProcessOwnershipAndCrashRecovery(t *testing.T) {
	store := newFakeWinFirewallStore("Ethernet")

	// Daemon A enables fallback mode and remains alive.
	devA := &windowsTUN{
		name:          "acktier-a",
		openDNSGuard:  func(uint64) (uintptr, error) { return 0, errors.New("wfp busy") },
		addRouteFn:    func(netip.Prefix, netip.Addr, uint32) error { return nil },
		deleteRouteFn: func(netip.Prefix, netip.Addr) error { return nil },
	}
	store.attach(devA, "daemon-A")
	if err := devA.SyncNetwork(RoutePlan{Exit: true}); err == nil {
		t.Fatal("expected degraded error from Daemon A")
	}
	if len(store.rules) != 2 {
		t.Fatalf("expected 2 live rules from Daemon A, got %d", len(store.rules))
	}

	// Daemon B starts on the same host and runs SyncRoutes(nil): MUST NOT claim or delete Daemon A's live rules!
	devB := &windowsTUN{
		name:          "acktier-b",
		addRouteFn:    func(netip.Prefix, netip.Addr, uint32) error { return nil },
		deleteRouteFn: func(netip.Prefix, netip.Addr) error { return nil },
	}
	store.attach(devB, "daemon-B")
	if err := devB.SyncRoutes(nil); err != nil {
		t.Fatalf("Daemon B SyncRoutes(nil) failed: %v", err)
	}
	if len(store.rules) != 2 {
		t.Fatalf("Daemon B deleted live Daemon A rules! remaining=%d", len(store.rules))
	}
	if devB.dnsFallbackDirty {
		t.Fatal("Daemon B must not claim live Daemon A rules as dirty")
	}

	// Now simulate Daemon A crashing (OS closes its owner mutex -> no longer alive).
	delete(store.aliveOwners, "daemon-A")

	// A new Daemon C starts with delete failing first -> retains dirty=true; retry deletes cleanly.
	store.removeErr = errors.New("firewall service busy")
	devC := &windowsTUN{
		name:          "acktier-c",
		addRouteFn:    func(netip.Prefix, netip.Addr, uint32) error { return nil },
		deleteRouteFn: func(netip.Prefix, netip.Addr) error { return nil },
	}
	store.attach(devC, "daemon-C")
	if err := devC.SyncRoutes(nil); !errors.Is(err, store.removeErr) {
		t.Fatalf("expected delete error on crashed-rule cleanup, got %v", err)
	}
	if !devC.dnsFallbackDirty || devC.dnsFallbackActive {
		t.Fatalf("expected dirty=true active=false after failed delete, got dirty=%v active=%v", devC.dnsFallbackDirty, devC.dnsFallbackActive)
	}

	store.removeErr = nil
	if err := devC.SyncRoutes(nil); err != nil {
		t.Fatalf("retry SyncRoutes(nil) failed: %v", err)
	}
	if devC.dnsFallbackDirty || len(store.rules) != 0 {
		t.Fatalf("expected crashed rules removed, dirty=%v remaining=%d", devC.dnsFallbackDirty, len(store.rules))
	}
}

func TestWindowsNamedMutexOwnerLiveness(t *testing.T) {
	ownerID := "test-owner-liveness"
	if isWindowsFallbackOwnerAlive(ownerID) {
		t.Fatal("owner mutex should not be alive before creation")
	}
	release, err := acquireWindowsFallbackOwnerMutex(ownerID)
	if err != nil {
		t.Fatalf("acquireWindowsFallbackOwnerMutex: %v", err)
	}
	if !isWindowsFallbackOwnerAlive(ownerID) {
		release()
		t.Fatal("expected owner mutex to report alive while held")
	}
	var locked bool
	if err := withWindowsFallbackLock(func() error {
		locked = true
		return nil
	}); err != nil || !locked {
		release()
		t.Fatalf("withWindowsFallbackLock failed: locked=%v err=%v", locked, err)
	}
	release()
	if isWindowsFallbackOwnerAlive(ownerID) {
		t.Fatal("expected owner mutex to report dead after release")
	}
}
