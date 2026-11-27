package dns

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsNRPTRemoveOrphanedAckTierRulesOnly(t *testing.T) {
	// Run the production cleanup script against in-memory cmdlet substitutes.
	const setup = `$ErrorActionPreference = 'Stop'
$script:removed = @()
function Get-DnsClientNrptRule { $script:rules }
function Remove-DnsClientNrptRule {
  param([Parameter(ValueFromPipeline)]$Rule, [switch]$Force)
  process { $script:removed += $Rule.Name }
}
$script:rules = @(
  [pscustomobject]@{ Name = 'ack-old'; DisplayName = 'AckTier Exit DNS'; Namespace = @('.'); NameServers = '100.100.100.100' }
  [pscustomobject]@{ Name = 'ack-new'; DisplayName = 'AckTier Exit DNS'; Comment = '` + nrptComment + `'; Namespace = @('.'); NameServers = '10.77.77.53' }
  [pscustomobject]@{ Name = 'other'; DisplayName = 'Company DNS'; Namespace = @('.'); NameServers = '100.100.100.100' }
  [pscustomobject]@{ Name = 'different-server'; DisplayName = 'AckTier Exit DNS'; Namespace = @('.'); NameServers = '192.0.2.53' }
  [pscustomobject]@{ Name = 'different-domain'; DisplayName = 'AckTier Exit DNS'; Namespace = @('.example.net'); NameServers = '100.100.100.100' }
)
Remove-Item Env:ACKTIER_NRPT_RULE -ErrorAction SilentlyContinue
`
	const check = `
if ($script:removed.Count -ne 2 -or !($script:removed -contains 'ack-old') -or !($script:removed -contains 'ack-new')) {
  throw "Expected only the orphaned AckTier rule to be removed: $script:removed"
}
`
	if _, err := dnsCommand("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", setup+removeExitNRPT+check); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsNRPTAddRejectsGroupPolicyShadowAndForeignRootRules(t *testing.T) {
	const script = `$ErrorActionPreference = 'Stop'
$env:ACKTIER_EXIT_RESOLVER = '100.100.100.100'
$script:gpPresent = $true
function Test-Path { param([string]$LiteralPath) $script:gpPresent }
function Get-DnsClientNrptRule { $script:rules }
function Add-DnsClientNrptRule {
  param([string]$Namespace, [string]$NameServers, [string]$DisplayName, [string]$Comment, [switch]$PassThru)
  [pscustomobject]@{ Name = '{ack-new}' }
}
function Set-DnsClientNrptRule {
  param([string]$Name, [string]$NameServers, [string]$Comment)
}
$script:rules = @()
$failed = $false
try {
  $null = & { ` + addExitNRPT + ` }
} catch {
  $failed = $_.Exception.Message -like '*Group Policy*'
}
if (!$failed) { throw 'Expected Group Policy NRPT shadow to be rejected' }

$script:gpPresent = $false
$got = & { ` + addExitNRPT + ` }
if ($got -ne '{ack-new}') { throw "Expected {ack-new}, got $got" }

$script:rules = @([pscustomobject]@{ Name = '{ack-existing}'; DisplayName = 'AckTier Exit DNS'; Namespace = @('.'); NameServers = '100.100.100.100' })
$got = & { ` + addExitNRPT + ` }
if ($got -ne '{ack-existing}') { throw "Expected existing rule reuse, got $got" }

$script:rules = @([pscustomobject]@{ Name = '{foreign}'; DisplayName = 'Other VPN'; Namespace = @('.'); NameServers = '192.0.2.53' })
$failed = $false
try {
  $null = & { ` + addExitNRPT + ` }
} catch {
  $failed = $_.Exception.Message -like '*existing NRPT rule*'
}
if (!$failed) { throw 'Expected foreign root NRPT rule to be rejected' }
`
	if _, err := dnsCommand("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script); err != nil {
		t.Fatal(err)
	}
}

type fakeWindowsAdapter struct {
	v4        []netip.Addr
	v6        []netip.Addr
	present   bool
	sets      int
	beforeSet func(v4, v6 []netip.Addr) error
}

func (f *fakeWindowsAdapter) getDNS() ([]netip.Addr, []netip.Addr, error) {
	if !f.present {
		return nil, nil, windows.ERROR_FILE_NOT_FOUND
	}
	return slices.Clone(f.v4), slices.Clone(f.v6), nil
}

func (f *fakeWindowsAdapter) setDNS(v4, v6 []netip.Addr) error {
	if !f.present {
		return windows.ERROR_FILE_NOT_FOUND
	}
	if f.beforeSet != nil {
		if err := f.beforeSet(v4, v6); err != nil {
			return err
		}
	}
	f.v4 = slices.Clone(v4)
	f.v6 = slices.Clone(v6)
	f.sets++
	return nil
}

func (f *fakeWindowsAdapter) exists() (bool, error) {
	return f.present, nil
}

func TestWindowsSystemDNSConfiguresAndRestoresWintunAdapter(t *testing.T) {
	origV4 := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	origV6 := []netip.Addr{netip.MustParseAddr("2001:db8::53")}
	adapter := &fakeWindowsAdapter{v4: origV4, v6: origV6, present: true}

	flushes := 0
	removedRule := ""
	d := SystemDNS{
		lookupAdapter: func(name string) (windowsDNSAdapter, error) {
			if name == "acktier" {
				return adapter, nil
			}
			return nil, nil
		},
		enableNRPT: func() (string, error) { return "{rule-1}", nil },
		disableNRPT: func(rule string) error {
			removedRule = rule
			return nil
		},
		acquireLock: func() (windows.Handle, error) { return 1, nil },
		releaseLock: func(windows.Handle) error { return nil },
		flushCache:  func() { flushes++ },
	}

	if err := d.Enable("acktier"); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if !slices.Equal(adapter.v4, []netip.Addr{MagicDNSIPv4}) || len(adapter.v6) != 0 {
		t.Fatalf("adapter DNS after Enable = (%v, %v), want ([%s], [])", adapter.v4, adapter.v6, MagicDNSIPv4)
	}
	if flushes != 1 {
		t.Fatalf("flushes after Enable = %d, want 1", flushes)
	}

	// Refresh is a no-op when MagicDNS is intact, and repairs drift when altered.
	setsBefore := adapter.sets
	if err := d.Refresh(); err != nil {
		t.Fatalf("Refresh intact: %v", err)
	}
	if adapter.sets != setsBefore {
		t.Fatalf("Refresh rewrote unchanged adapter DNS")
	}
	adapter.v4 = nil
	if err := d.Refresh(); err != nil {
		t.Fatalf("Refresh drift: %v", err)
	}
	if !slices.Equal(adapter.v4, []netip.Addr{MagicDNSIPv4}) {
		t.Fatalf("adapter DNS after Refresh = %v, want [%s]", adapter.v4, MagicDNSIPv4)
	}

	if err := d.Disable(); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	if removedRule != "{rule-1}" {
		t.Fatalf("removed NRPT rule = %q, want {rule-1}", removedRule)
	}
	if !slices.Equal(adapter.v4, origV4) || !slices.Equal(adapter.v6, origV6) {
		t.Fatalf("restored adapter DNS = (%v, %v), want (%v, %v)", adapter.v4, adapter.v6, origV4, origV6)
	}
}

func TestWindowsSystemDNSRollsBackAdapterWhenNRPTFails(t *testing.T) {
	origV4 := []netip.Addr{netip.MustParseAddr("192.0.2.11")}
	adapter := &fakeWindowsAdapter{v4: origV4, present: true}
	unlocked := false
	d := SystemDNS{
		lookupAdapter: func(string) (windowsDNSAdapter, error) { return adapter, nil },
		enableNRPT:    func() (string, error) { return "", errors.New("foreign NRPT rule") },
		acquireLock:   func() (windows.Handle, error) { return 1, nil },
		releaseLock: func(windows.Handle) error {
			unlocked = true
			return nil
		},
		flushCache: func() {},
	}

	if err := d.Enable("acktier"); err == nil {
		t.Fatal("expected Enable failure when NRPT fails")
	}
	if !unlocked {
		t.Fatal("expected NRPT lock to be released on failure")
	}
	if !slices.Equal(adapter.v4, origV4) {
		t.Fatalf("adapter DNS after rollback = %v, want %v", adapter.v4, origV4)
	}
}

func TestWindowsSystemDNSDisableToleratesDestroyedWintunAdapter(t *testing.T) {
	adapter := &fakeWindowsAdapter{present: true}
	d := SystemDNS{
		lookupAdapter: func(string) (windowsDNSAdapter, error) { return adapter, nil },
		enableNRPT:    func() (string, error) { return "{rule-2}", nil },
		disableNRPT:   func(string) error { return nil },
		acquireLock:   func() (windows.Handle, error) { return 1, nil },
		releaseLock:   func(windows.Handle) error { return nil },
		flushCache:    func() {},
	}
	if err := d.Enable("acktier"); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	adapter.present = false
	if err := d.Disable(); err != nil {
		t.Fatalf("Disable after adapter removal: %v", err)
	}
}

func stubWindowsSystemDNS(adapter windowsDNSAdapter) SystemDNS {
	return SystemDNS{
		lookupAdapter: func(string) (windowsDNSAdapter, error) { return adapter, nil },
		enableNRPT:    func() (string, error) { return "{test-rule}", nil },
		disableNRPT:   func(string) error { return nil },
		acquireLock:   func() (windows.Handle, error) { return 1, nil },
		releaseLock:   func(windows.Handle) error { return nil },
		flushCache:    func() {},
	}
}

func TestWindowsSystemDNSRollsBackPartialAdapterWrite(t *testing.T) {
	origV4 := []netip.Addr{netip.MustParseAddr("192.0.2.53")}
	origV6 := []netip.Addr{netip.MustParseAddr("2001:db8::53")}
	adapter := &fakeWindowsAdapter{v4: origV4, v6: origV6, present: true}
	writeErr := errors.New("IPv6 write failed")
	adapter.beforeSet = func(v4, _ []netip.Addr) error {
		if slices.Equal(v4, []netip.Addr{MagicDNSIPv4}) {
			adapter.v4 = slices.Clone(v4)
			return writeErr
		}
		return nil
	}
	d := stubWindowsSystemDNS(adapter)
	d.enableNRPT = func() (string, error) {
		t.Fatal("installed NRPT after the adapter write failed")
		return "", nil
	}
	if err := d.Enable("acktier"); !errors.Is(err, writeErr) {
		t.Fatalf("Enable: %v, want %v", err, writeErr)
	}
	if !slices.Equal(adapter.v4, origV4) || !slices.Equal(adapter.v6, origV6) {
		t.Fatalf("adapter DNS after rollback = (%v, %v), want (%v, %v)", adapter.v4, adapter.v6, origV4, origV6)
	}
}

func TestWindowsSystemDNSRetriesAdapterRollbackBeforeReenabling(t *testing.T) {
	origV4 := []netip.Addr{netip.MustParseAddr("192.0.2.53")}
	adapter := &fakeWindowsAdapter{v4: origV4, present: true}
	writeErr, rollbackErr := errors.New("IPv6 write failed"), errors.New("DNS rollback failed")
	attempts := 0
	adapter.beforeSet = func(v4, _ []netip.Addr) error {
		attempts++
		switch attempts {
		case 1:
			adapter.v4 = slices.Clone(v4)
			return writeErr
		case 2:
			return rollbackErr
		}
		return nil
	}
	d := stubWindowsSystemDNS(adapter)
	if err := d.Enable("acktier"); !errors.Is(err, writeErr) || !errors.Is(err, rollbackErr) {
		t.Fatalf("Enable: %v, want both the write and rollback errors", err)
	}
	if err := d.Enable("acktier"); err != nil {
		t.Fatalf("Enable retry: %v", err)
	}
	if err := d.Disable(); err != nil {
		t.Fatalf("Disable after Enable retry: %v", err)
	}
	if !slices.Equal(adapter.v4, origV4) {
		t.Fatalf("restored IPv4 DNS = %v, want %v", adapter.v4, origV4)
	}
}

func TestWindowsSystemDNSRejectsMissingNamedAdapter(t *testing.T) {
	d := stubWindowsSystemDNS(nil)
	installs := 0
	d.enableNRPT = func() (string, error) {
		installs++
		return "{test-rule}", nil
	}
	if err := d.Enable("missing-acktier"); !errors.Is(err, windows.ERROR_NOT_FOUND) || installs != 0 {
		t.Fatalf("Enable with missing adapter: %v, NRPT installs=%d", err, installs)
	}
	// An empty name explicitly selects NRPT-only mode for policy recovery tests.
	if err := d.Enable(""); err != nil || installs != 1 {
		t.Fatalf("Enable in NRPT-only mode: %v, NRPT installs=%d", err, installs)
	}
}

func TestWindowsSystemDNSRetriesNRPTCleanupAfterLockContention(t *testing.T) {
	d := stubWindowsSystemDNS(nil)
	held := true
	d.acquireLock = func() (windows.Handle, error) {
		if held {
			return 0, errNRPTInUse
		}
		return 1, nil
	}
	removals, flushes := 0, 0
	d.disableNRPT = func(string) error {
		removals++
		return nil
	}
	d.flushCache = func() { flushes++ }
	if err := d.Disable(); err != nil || removals != 0 || flushes != 0 {
		t.Fatalf("Disable with lock held: %v, removals=%d, flushes=%d", err, removals, flushes)
	}
	held = false
	if err := d.Disable(); err != nil || removals != 1 || flushes != 1 {
		t.Fatalf("Disable after owner is gone: %v, removals=%d, flushes=%d", err, removals, flushes)
	}
}
