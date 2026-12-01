//go:build windows

package tun

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

type fakeWinFirewallStore struct {
	mu          sync.Mutex
	rules       map[string]winFallbackRuleInfo
	aliveOwners map[string]bool
	adapters    []string
	installErr  error
	removeErr   error
	listErr     error
	profileErr  error
	dropTCP     bool
	inactive    bool
	wrongPort   bool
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
	var nextSession uintptr
	d.openExitGuardFn = func(uint64, []windowsExitLAN) (wfpGuardSession, error) {
		nextSession++
		return wfpGuardSession{handle: nextSession}, nil
	}
	d.closeExitGuardFn = func(uintptr) error { return nil }
	d.probeExitGuardFn = func(wfpGuardSession) error { return nil }
	d.exitLANLUIDFn = func(index uint32) (winipcfg.LUID, error) { return winipcfg.LUID(index), nil }
	d.listRoutesFn = func() ([]winipcfg.MibIPforwardRow2, error) {
		rows := make([]winipcfg.MibIPforwardRow2, 0, len(d.routes))
		for p := range d.routes {
			rows = append(rows, testWindowsRoute(d.luid, p, 0))
		}
		return rows, nil
	}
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
	d.listFallbackRulesFn = func(activeAdapters []string) ([]winFallbackRuleInfo, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.listErr != nil {
			return nil, s.listErr
		}
		if activeAdapters != nil {
			if s.profileErr != nil {
				return nil, s.profileErr
			}
			if s.inactive {
				return nil, nil
			}
		}
		out := make([]winFallbackRuleInfo, 0, len(s.rules))
		for _, r := range s.rules {
			if activeAdapters != nil {
				if r.Disabled {
					continue
				}
				if s.wrongPort {
					r.RemotePorts = []string{"53"}
				}
			}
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
			RemotePorts: []string{"53", "853"},
			Interfaces:  slices.Clone(adapters),
		}
		if !s.dropTCP {
			s.rules[tcpName] = winFallbackRuleInfo{
				DisplayName: tcpName,
				Description: desc,
				OwnerID:     id,
				Gen:         fmt.Sprintf("%d", gen),
				Protocol:    "TCP",
				RemotePorts: []string{"53", "853"},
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

func testWindowsRoute(luid winipcfg.LUID, prefix netip.Prefix, metric uint32) winipcfg.MibIPforwardRow2 {
	row := winipcfg.MibIPforwardRow2{InterfaceLUID: luid, Metric: metric}
	_ = row.DestinationPrefix.SetPrefix(prefix)
	_ = row.NextHop.SetAddr(windowsOnLink(prefix))
	return row
}

func TestWindowsExitRestoresDriftedRoutesUnderIndependentGuard(t *testing.T) {
	dev := &windowsTUN{name: "acktier", luid: 7, dnsGuardSession: 1}
	newFakeWinFirewallStore("Ethernet").attach(dev, "test-owner")
	installed := make(map[netip.Prefix]winipcfg.MibIPforwardRow2)
	dev.listRoutesFn = func() ([]winipcfg.MibIPforwardRow2, error) {
		var rows []winipcfg.MibIPforwardRow2
		for _, row := range installed {
			rows = append(rows, row)
		}
		return rows, nil
	}
	adds := 0
	var addErr error
	dev.addRouteFn = func(prefix netip.Prefix, _ netip.Addr, metric uint32) error {
		if dev.exitGuard.handle == 0 {
			t.Fatal("route changed before exit guard was installed")
		}
		adds++
		if addErr != nil {
			return addErr
		}
		installed[prefix] = testWindowsRoute(dev.luid, prefix, metric)
		return nil
	}
	plan := RoutePlan{Exit: true}
	if err := dev.SyncNetwork(plan); err != nil || adds != 4 {
		t.Fatalf("initial exit install: routes added=%d err=%v", adds, err)
	}
	if err := dev.SyncNetwork(plan); err != nil || adds != 4 {
		t.Fatalf("healthy route scan reinstalled routes: routes added=%d err=%v", adds, err)
	}
	v4 := netip.MustParsePrefix("0.0.0.0/1")
	v6 := netip.MustParsePrefix("8000::/1")
	delete(installed, v4)
	installed[v6] = testWindowsRoute(dev.luid, v6, 9)
	addErr = errors.New("interface temporarily unavailable")
	if err := dev.SyncNetwork(plan); !errors.Is(err, addErr) || dev.exitGuard.handle == 0 {
		t.Fatalf("route failure must keep guard enabled: handle=%d err=%v", dev.exitGuard.handle, err)
	}
	addErr = nil
	if err := dev.SyncNetwork(plan); err != nil || installed[v4].InterfaceLUID != dev.luid || installed[v6].Metric != 0 {
		t.Fatalf("failed to restore IPv4 route or IPv6 metric: %v", err)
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
	store.listErr = errors.New("cannot enumerate persistent firewall policy")
	if err := devC.SyncRoutes(nil); !errors.Is(err, store.listErr) || devC.dnsFallbackRecovered {
		t.Fatalf("failed recovery must propagate and be retried: err=%v recovered=%v", err, devC.dnsFallbackRecovered)
	}
	store.listErr = nil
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

func TestWindowsFallbackRequiresEffectiveDNSRules(t *testing.T) {
	store := newFakeWinFirewallStore("Ethernet")
	dev := &windowsTUN{name: "acktier", openDNSGuard: func(uint64) (uintptr, error) {
		return 0, errors.New("WFP DNS guard unavailable")
	}}
	store.attach(dev, "daemon")
	plan := RoutePlan{Exit: true}
	dev.addRouteFn = func(netip.Prefix, netip.Addr, uint32) error { return nil }
	dev.deleteRouteFn = func(netip.Prefix, netip.Addr) error { return nil }

	store.inactive = true
	if err := dev.SyncNetwork(plan); err == nil || dev.dnsFallbackActive || len(store.rules) != 2 {
		t.Fatalf("persistent rules must not be considered effective: err=%v active=%v rules=%d", err, dev.dnsFallbackActive, len(store.rules))
	}
	if err := dev.SyncNetwork(plan); err == nil || dev.dnsFallbackActive || len(store.rules) != 2 {
		t.Fatalf("inactive retry must not create duplicate generations: err=%v active=%v rules=%d", err, dev.dnsFallbackActive, len(store.rules))
	}
	store.inactive = false
	store.wrongPort = true
	if err := dev.SyncNetwork(plan); err == nil || dev.dnsFallbackActive || len(store.rules) != 2 {
		t.Fatalf("incomplete ports must not be accepted or cause cleanup: err=%v active=%v rules=%d", err, dev.dnsFallbackActive, len(store.rules))
	}
	store.wrongPort = false
	store.profileErr = errors.New("effective firewall profile is disabled")
	if err := dev.SyncNetwork(plan); !errors.Is(err, store.profileErr) || dev.dnsFallbackActive || len(store.rules) != 2 {
		t.Fatalf("profile verification failure must preserve existing rules: err=%v active=%v rules=%d", err, dev.dnsFallbackActive, len(store.rules))
	}
	store.profileErr = nil
	if degraded, _ := IsDegradedDNSGuardOnly(dev.SyncNetwork(plan)); !degraded || !dev.dnsFallbackActive || len(store.rules) != 2 {
		t.Fatalf("verified fallback must become ready and clean up old rules: active=%v rules=%d", dev.dnsFallbackActive, len(store.rules))
	}

	// Same adapters, but an external actor disables one persistent rule -> must mint a new clean generation and remove the disabled one!
	for name, r := range store.rules {
		if r.Protocol == "UDP" {
			r.Disabled = true
			store.rules[name] = r
		}
	}
	prevGen := dev.dnsFallbackGen
	if err := dev.SyncNetwork(plan); err == nil {
		t.Fatal("expected degraded warning after rebuilding disabled rule")
	} else if degraded, _ := IsDegradedDNSGuardOnly(err); !degraded {
		t.Fatalf("expected disabled persistent rule to be rebuilt and become degraded-ready, got %v", err)
	}
	if dev.dnsFallbackGen <= prevGen || len(store.rules) != 2 {
		t.Fatalf("expected new generation replacing disabled rule: prevGen=%d newGen=%d rules=%d", prevGen, dev.dnsFallbackGen, len(store.rules))
	}
	for _, r := range store.rules {
		if r.Disabled {
			t.Fatalf("disabled rule survived rebuild: %+v", r)
		}
	}

	// Same adapters, but an external actor tampers with RemotePorts in persistent store -> must mint a new clean generation and remove tampered one!
	for name, r := range store.rules {
		if r.Protocol == "TCP" {
			r.RemotePorts = []string{"53"} // missing 853
			store.rules[name] = r
		}
	}
	prevGen = dev.dnsFallbackGen
	if err := dev.SyncNetwork(plan); err == nil {
		t.Fatal("expected degraded warning after rebuilding tampered ports")
	} else if degraded, _ := IsDegradedDNSGuardOnly(err); !degraded {
		t.Fatalf("expected tampered persistent rule to be rebuilt and become degraded-ready, got %v", err)
	}
	if dev.dnsFallbackGen <= prevGen || len(store.rules) != 2 {
		t.Fatalf("expected new generation replacing tampered-port rule: prevGen=%d newGen=%d rules=%d", prevGen, dev.dnsFallbackGen, len(store.rules))
	}
	for _, r := range store.rules {
		if !slices.Contains(r.RemotePorts, "53") || !slices.Contains(r.RemotePorts, "853") {
			t.Fatalf("tampered-port rule survived rebuild: %+v", r)
		}
	}
}

func TestWindowsExitRequiresTrafficGuardEvenWithEffectiveDNSFallback(t *testing.T) {
	store := newFakeWinFirewallStore("Ethernet")
	dnsErr := errors.New("WFP DNS guard unavailable")
	trafficErr := errors.New("WFP traffic guard unavailable")
	dev := &windowsTUN{
		name:          "acktier",
		openDNSGuard:  func(uint64) (uintptr, error) { return 0, dnsErr },
		addRouteFn:    func(netip.Prefix, netip.Addr, uint32) error { return nil },
		deleteRouteFn: func(netip.Prefix, netip.Addr) error { return nil },
	}
	store.attach(dev, "daemon")
	openTraffic := dev.openExitGuardFn
	dev.openExitGuardFn = func(uint64, []windowsExitLAN) (wfpGuardSession, error) {
		return wfpGuardSession{}, trafficErr
	}

	plan := RoutePlan{Exit: true}
	err := dev.SyncNetwork(plan)
	degraded, _ := IsDegradedDNSGuardOnly(err)
	if !errors.Is(err, dnsErr) || !errors.Is(err, trafficErr) || degraded || !dev.dnsFallbackActive || len(dev.routes) != 4 {
		t.Fatalf("expected hard traffic-guard error with DNS fallback and capture routes retained: %v", err)
	}

	dev.openExitGuardFn = openTraffic
	err = dev.SyncNetwork(plan)
	degraded, allowsUnderlayDNS := IsDegradedDNSGuardOnly(err)
	if !degraded || allowsUnderlayDNS || dev.exitGuard.handle == 0 {
		t.Fatalf("expected only the DNS fallback warning once the traffic guard is active: %v", err)
	}
}

func TestWindowsFirewallPowerShellPreservesAdapterAlias(t *testing.T) {
	const alias = "本地连接"
	const script = `
[string[]]$names = ConvertFrom-Json -InputObject $env:ACKTIER_TEST_ADAPTER_ALIASES
if ($names.Count -ne 2 -or $names -notcontains 'Ethernet') { throw 'invalid alias array' }
$names[1]
`
	out, err := runPowerShellFirewall(script, `ACKTIER_TEST_ADAPTER_ALIASES=["Ethernet","`+alias+`"]`)
	if err != nil || out != alias {
		t.Fatalf("PowerShell adapter alias = %q, err=%v; want %q", out, err, alias)
	}
}

func TestWindowsFallbackRuleScopeRejectsNarrowedRules(t *testing.T) {
	script := validateFallbackRuleScopeScript + `
$ErrorActionPreference = 'Stop'
$rule = @{ PolicyAppId = $null }
$port = @{ LocalPort = 'Any'; DynamicTarget = 'Any' }
$addresses = @{ LocalAddress = @('Any'); RemoteAddress = @('Any') }
$application = @{ Program = 'Any'; Package = $null; PolicyAppId = $null }
$service = @{ Service = 'Any' }
$interfaceType = @{ InterfaceType = 'Any' }
$security = @{ Authentication = 'NotRequired'; Encryption = 'NotRequired'; LocalUser = 'Any'; RemoteUser = 'Any'; RemoteMachine = 'Any'; OverrideBlockRules = $false }
function Check-Scope {
  Test-AckTierFallbackRuleScope $rule $port $addresses $application $service $interfaceType $security
}
if (-not (Check-Scope)) { throw 'unrestricted rule not recognized' }
$addresses.RemoteAddress = @('192.0.2.1')
if (Check-Scope) { throw 'address-scoped rule accepted' }
$addresses.RemoteAddress = @('Any')
$application.Program = 'C:\thing.exe'
if (Check-Scope) { throw 'application-scoped rule accepted' }
$application.Program = 'Any'
$port.LocalPort = '5300'
if (Check-Scope) { throw 'local-port-scoped rule accepted' }
`
	if out, err := runPowerShellFirewall(script); err != nil {
		t.Fatalf("PowerShell scope verification: %v (%s)", err, out)
	}
}

func TestWindowsFallbackChecksOnlyApplicableFirewallProfiles(t *testing.T) {
	const script = `$ErrorActionPreference = 'Stop'
` + validateFallbackProfilesScript + `
$adapters = @(
  [PSCustomObject]@{Name='Ethernet'; ifIndex=1}
  [PSCustomObject]@{Name='Hidden vNIC'; ifIndex=2}
)
$connections = @([PSCustomObject]@{InterfaceIndex=1; NetworkCategory='Private'})
$profiles = @(
  [PSCustomObject]@{Name='Domain'; Enabled='False'}
  [PSCustomObject]@{Name='Private'; Enabled='True'; AllowLocalFirewallRules='True'}
  [PSCustomObject]@{Name='Public'; Enabled='False'}
)

# Hidden vNIC is unprofiled; Private is the only active profile.
Assert-AckTierFallbackProfiles $adapters $connections $profiles 2

# An actually active Public profile still must be enforced (Private|Public).
$blocked = $false
try { Assert-AckTierFallbackProfiles $adapters $connections $profiles 6 }
catch { if ($_ -notlike '*profile Public*') { throw }; $blocked = $true }
if (!$blocked) { throw 'disabled active profile was accepted' }

# The explicit Ethernet profile must also be enforced.
$profiles[1].AllowLocalFirewallRules = 'False'
$blocked = $false
try { Assert-AckTierFallbackProfiles $adapters $connections $profiles 2 }
catch { if ($_ -notlike '*profile Private*Ethernet*') { throw }; $blocked = $true }
if (!$blocked) { throw 'profile rejecting local rules was accepted' }
`
	if out, err := runPowerShellFirewall(script); err != nil {
		t.Fatalf("validate fallback firewall profiles: %v\n%s", err, out)
	}
}

func TestWindowsNamedMutexOwnerLiveness(t *testing.T) {
	ownerID := fmt.Sprintf("test-owner-liveness-%d", os.Getpid())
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
	if err := withWindowsFallbackLock(ownerID, func() error {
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

func TestWindowsFallbackLockAcrossProcesses(t *testing.T) {
	const helper = "ACKTIER_TEST_FALLBACK_LOCK_HELPER"
	const testLock = "ACKTIER_TEST_FALLBACK_LOCK_NAME"
	if mode := os.Getenv(helper); mode != "" {
		lockName := os.Getenv(testLock)
		if mode == "busy" {
			h, err := createNamedMutex(lockName)
			if err != nil {
				t.Fatal(err)
			}
			defer windows.CloseHandle(h)
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			event, err := windows.WaitForSingleObject(h, 0)
			if event == windows.WAIT_OBJECT_0 || event == uint32(windows.WAIT_ABANDONED) {
				_ = windows.ReleaseMutex(h)
			}
			if err != nil || event != uint32(windows.WAIT_TIMEOUT) {
				t.Fatalf("other process entered held mutex: event=%#x err=%v", event, err)
			}
		} else if err := withWindowsFallbackLock(lockName, func() error { return nil }); err != nil {
			t.Fatalf("other process could not acquire released mutex: %v", err)
		}
		return
	}

	lockName := fmt.Sprintf("AckTierFallbackLockTest-%d", os.Getpid())
	runChild := func(mode string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWindowsFallbackLockAcrossProcesses$")
		cmd.Env = append(os.Environ(), helper+"="+mode, testLock+"="+lockName)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("mutex helper %s: %w: %s", mode, err, out)
		}
		return nil
	}
	if err := withWindowsFallbackLock(lockName, func() error {
		thread := windows.GetCurrentThreadId()
		if err := runChild("busy"); err != nil {
			return err
		}
		if windows.GetCurrentThreadId() != thread {
			return errors.New("mutex callback migrated to another OS thread")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := runChild("free"); err != nil {
		t.Fatal(err)
	}
}
