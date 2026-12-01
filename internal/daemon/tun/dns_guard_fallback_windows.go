//go:build windows

package tun

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

const (
	winFallbackDNSGroup      = "AckTier Exit DNS Fallback"
	winFallbackDNSDescPrefix = "AckTier managed exit DNS fallback"
	winFallbackDNSUDPPrefix  = "AckTier Exit DNS Fallback UDP"
	winFallbackDNSTCPPrefix  = "AckTier Exit DNS Fallback TCP"

	winFallbackLockBase         = "AckTierExitDNSFallbackLock"
	winFallbackOwnerMutexPrefix = "AckTierExitDNSFallbackOwner-"
)

type winFallbackRuleInfo struct {
	DisplayName string
	Description string
	OwnerID     string
	Gen         string
	Protocol    string // "UDP" | "TCP"
	RemotePorts []string
	Interfaces  []string // sorted unique adapter aliases
	Disabled    bool     // true if persistent rule is disabled or has invalid direction/action/profile
}

func (d *windowsTUN) withFallbackLock(fn func() error) error {
	if d.fallbackLockFn != nil {
		return d.fallbackLockFn(fn)
	}
	return withWindowsFallbackLock(winFallbackLockBase, fn)
}

func (d *windowsTUN) ensureFallbackOwner() error {
	if d.dnsOwnerID == "" {
		var rnd [4]byte
		_, _ = rand.Read(rnd[:])
		d.dnsOwnerID = fmt.Sprintf("p%d-%s", os.Getpid(), hex.EncodeToString(rnd[:]))
	}
	if d.dnsOwnerRelease != nil {
		return nil
	}
	acquireFn := acquireWindowsFallbackOwnerMutex
	if d.acquireOwnerFn != nil {
		acquireFn = d.acquireOwnerFn
	} else if d.fallbackLockFn != nil {
		// Unit tests injecting a synthetic lock do not need real kernel mutex handles.
		d.dnsOwnerRelease = func() {}
		return nil
	}
	rel, err := acquireFn(d.dnsOwnerID)
	if err != nil {
		return err
	}
	d.dnsOwnerRelease = rel
	return nil
}

func (d *windowsTUN) releaseFallbackOwner() {
	if d.dnsOwnerRelease != nil {
		d.dnsOwnerRelease()
		d.dnsOwnerRelease = nil
	}
}

func (d *windowsTUN) isFallbackOwnerAlive(ownerID string) bool {
	if ownerID == "" {
		return false
	}
	if ownerID == d.dnsOwnerID && d.dnsOwnerRelease != nil {
		return true
	}
	if d.ownerAliveFn != nil {
		return d.ownerAliveFn(ownerID)
	}
	return isWindowsFallbackOwnerAlive(ownerID)
}

func (d *windowsTUN) listPhysicalAdapters(tunIface string) ([]string, error) {
	if d.listPhysicalAdaptersFn != nil {
		adapters, err := d.listPhysicalAdaptersFn(tunIface)
		if err != nil {
			return nil, err
		}
		return normalizeAdapterList(adapters), nil
	}
	return listWindowsPhysicalAdapters(tunIface)
}

// A nil adapter list reads persistent rules for ownership/cleanup. A nonempty
// list reads active rules after checking the effective profiles of the adapters.
func (d *windowsTUN) listFallbackRules(activeAdapters []string) ([]winFallbackRuleInfo, error) {
	if d.listFallbackRulesFn != nil {
		return d.listFallbackRulesFn(activeAdapters)
	}
	return listWindowsFallbackRules(d.name, activeAdapters)
}

func (d *windowsTUN) installFallbackGen(ownerID string, gen uint64, adapters []string) error {
	if d.installFallbackGenFn != nil {
		return d.installFallbackGenFn(ownerID, gen, adapters)
	}
	return installWindowsFallbackGen(ownerID, gen, adapters)
}

func (d *windowsTUN) removeFallbackRules(displayNames []string) error {
	if len(displayNames) == 0 {
		return nil
	}
	if d.removeFallbackRulesFn != nil {
		return d.removeFallbackRulesFn(displayNames)
	}
	return removeWindowsFallbackRules(displayNames)
}

// recoverFallbackDNSGuard inspects the host firewall under the host mutex and
// claims only rules owned by this instance or by dead/crashed daemons.
// Live rules owned by another running daemon are never claimed or removed.
func (d *windowsTUN) recoverFallbackDNSGuard() error {
	return d.withFallbackLock(func() error {
		rules, err := d.listFallbackRules(nil)
		if err != nil {
			return fmt.Errorf("recover Windows fallback DNS guard: %w", err)
		}
		for _, r := range rules {
			if r.OwnerID == d.dnsOwnerID && d.dnsOwnerID != "" {
				d.dnsFallbackDirty = true
				break
			}
			if r.OwnerID == "" || !d.isFallbackOwnerAlive(r.OwnerID) {
				d.dnsFallbackDirty = true
				break
			}
		}
		d.dnsFallbackRecovered = true
		return nil
	})
}

// reconcileFallbackDNSGuard ensures the active Windows Firewall fallback rules
// cover the current physical adapter set. When adapters change, new rules are
// added and verified BEFORE expired rules are removed so no leak window opens.
func (d *windowsTUN) reconcileFallbackDNSGuard() error {
	return d.withFallbackLock(func() error {
		d.dnsFallbackActive = false
		if err := d.ensureFallbackOwner(); err != nil {
			return fmt.Errorf("acquire fallback DNS guard owner lock: %w", err)
		}
		adapters, err := d.listPhysicalAdapters(d.name)
		if err != nil {
			return fmt.Errorf("enumerate physical adapters for fallback DNS guard: %w", err)
		}
		if len(adapters) == 0 {
			return errors.New("no physical adapters found for interface-scoped DNS fallback guard")
		}
		existing, err := d.listFallbackRules(nil)
		if err != nil {
			return fmt.Errorf("inspect persistent fallback DNS guard rules: %w", err)
		}

		var ownRules []winFallbackRuleInfo
		var deadNames []string
		for _, r := range existing {
			if r.OwnerID == d.dnsOwnerID {
				ownRules = append(ownRules, r)
				if g, err := strconv.ParseUint(r.Gen, 10, 64); err == nil && g > d.dnsFallbackGen {
					d.dnsFallbackGen = g
				}
			} else if r.OwnerID == "" || !d.isFallbackOwnerAlive(r.OwnerID) {
				deadNames = append(deadNames, r.DisplayName)
			}
		}

		active, activeErr := d.listFallbackRules(adapters)
		var activeGen string
		var activeOK bool
		if activeErr == nil {
			activeGen, activeOK = findMatchingFallbackGen(active, d.dnsOwnerID, "", adapters)
		}
		if activeErr != nil || !activeOK {
			// Distinguish between:
			// (A) Intact persistent rules temporarily suppressed by effective policy -> reuse same gen, do not pile up rules.
			// (B) Missing, disabled, or tampered persistent rules -> mint a new generation, verify active, then retire old gen.
			if persistentGen, persistentOK := findMatchingFallbackGen(ownRules, d.dnsOwnerID, "", adapters); persistentOK {
				d.dnsFallbackDirty = true
				if activeErr != nil {
					return fmt.Errorf("Windows Firewall fallback DNS guard generation %s suppressed by effective policy: %w", persistentGen, activeErr)
				}
				return fmt.Errorf("Windows Firewall fallback DNS guard generation %s is intact in persistent store but suppressed by effective policy", persistentGen)
			}
			d.dnsFallbackGen++
			d.dnsFallbackAdapters = adapters
			activeGen = fmt.Sprintf("%d", d.dnsFallbackGen)
			d.dnsFallbackDirty = true
			if err := d.installFallbackGen(d.dnsOwnerID, d.dnsFallbackGen, adapters); err != nil {
				return fmt.Errorf("install Windows Firewall fallback DNS guard: %w", err)
			}
			// Persistent rules can still be suppressed by effective policy.
			verified, err := d.listFallbackRules(adapters)
			if err != nil {
				return fmt.Errorf("verify Windows Firewall fallback DNS guard: %w", err)
			}
			if _, ok := findMatchingFallbackGen(verified, d.dnsOwnerID, activeGen, adapters); !ok {
				return errors.New("Windows Firewall fallback DNS guard verification failed: current adapters not fully covered")
			}
		}

		// Clean up from persistent inventory, including disabled or suppressed rules.
		removeNames := deadNames
		for _, r := range ownRules {
			if r.Gen != activeGen {
				removeNames = append(removeNames, r.DisplayName)
			}
		}
		d.dnsFallbackDirty = true
		if len(removeNames) > 0 {
			if err := d.removeFallbackRules(removeNames); err != nil {
				// New generation is active, but keep dirty set and surface cleanup error.
				return fmt.Errorf("remove superseded fallback DNS guard rules: %w", err)
			}
		}
		d.dnsFallbackActive = true
		return nil
	})
}

// cleanupFallbackDNSGuard removes only rules owned by this instance or dead/crashed
// daemons under the host mutex, leaving any other live daemon's rules intact.
func (d *windowsTUN) cleanupFallbackDNSGuard() error {
	return d.withFallbackLock(func() error {
		rules, err := d.listFallbackRules(nil)
		if err != nil {
			return fmt.Errorf("list fallback DNS guard rules for cleanup: %w", err)
		}
		var toRemove []string
		for _, r := range rules {
			if d.dnsOwnerID != "" && r.OwnerID == d.dnsOwnerID {
				toRemove = append(toRemove, r.DisplayName)
			} else if r.OwnerID == "" || !d.isFallbackOwnerAlive(r.OwnerID) {
				toRemove = append(toRemove, r.DisplayName)
			}
		}
		if len(toRemove) > 0 {
			if err := d.removeFallbackRules(toRemove); err != nil {
				return fmt.Errorf("remove fallback DNS guard rules: %w", err)
			}
		}
		d.dnsFallbackActive = false
		d.dnsFallbackDirty = false
		d.releaseFallbackOwner()
		return nil
	})
}

func normalizeAdapterList(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, a := range in {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		key := strings.ToLower(a)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, a)
	}
	slices.SortFunc(out, func(a, b string) int {
		return strings.Compare(strings.ToLower(a), strings.ToLower(b))
	})
	return out
}

func adaptersEqualFold(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !strings.EqualFold(a[i], b[i]) {
			return false
		}
	}
	return true
}

func findMatchingFallbackGen(rules []winFallbackRuleInfo, ownerID, generation string, adapters []string) (string, bool) {
	byGen := make(map[string][2]bool)
	for _, r := range rules {
		if r.Disabled || r.OwnerID != ownerID || r.Gen == "" || (generation != "" && r.Gen != generation) ||
			!adaptersEqualFold(r.Interfaces, adapters) ||
			!slices.Contains(r.RemotePorts, "53") || !slices.Contains(r.RemotePorts, "853") {
			continue
		}
		st := byGen[r.Gen]
		switch strings.ToUpper(strings.TrimSpace(r.Protocol)) {
		case "UDP":
			st[0] = true
		case "TCP":
			st[1] = true
		}
		byGen[r.Gen] = st
	}
	for gen, st := range byGen {
		if st[0] && st[1] {
			return gen, true
		}
	}
	return "", false
}

func parseFallbackDescription(desc string) (ownerID, gen string) {
	for _, tok := range strings.Fields(desc) {
		if strings.HasPrefix(tok, "owner=") {
			ownerID = strings.TrimPrefix(tok, "owner=")
		} else if strings.HasPrefix(tok, "gen=") {
			gen = strings.TrimPrefix(tok, "gen=")
		}
	}
	return ownerID, gen
}

func formatFallbackDescription(ownerID string, gen uint64) string {
	return fmt.Sprintf("%s owner=%s gen=%d", winFallbackDNSDescPrefix, ownerID, gen)
}

func createNamedMutex(baseName string) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(`Global\` + baseName)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateMutex(nil, false, name)
	if h != 0 {
		return h, nil
	}
	return 0, err
}

func withWindowsFallbackLock(lockName string, fn func() error) (err error) {
	h, err := createNamedMutex(lockName)
	if err != nil {
		return fmt.Errorf("create fallback firewall lock: %w", err)
	}
	defer windows.CloseHandle(h)

	// Win32 mutex ownership belongs to the OS thread, not the goroutine.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	event, err := windows.WaitForSingleObject(h, 20_000)
	if err != nil {
		return fmt.Errorf("wait fallback firewall lock: %w", err)
	}
	if event != windows.WAIT_OBJECT_0 && event != uint32(windows.WAIT_ABANDONED) {
		return fmt.Errorf("acquire fallback firewall lock: wait status %#x", event)
	}
	defer func() {
		if releaseErr := windows.ReleaseMutex(h); releaseErr != nil {
			err = errors.Join(err, fmt.Errorf("release fallback firewall lock: %w", releaseErr))
		}
	}()
	return fn()
}

func acquireWindowsFallbackOwnerMutex(ownerID string) (func(), error) {
	h, err := createNamedMutex(winFallbackOwnerMutexPrefix + ownerID)
	if err != nil {
		return nil, fmt.Errorf("create fallback owner mutex: %w", err)
	}
	return func() {
		_ = windows.CloseHandle(h)
	}, nil
}

func isWindowsFallbackOwnerAlive(ownerID string) bool {
	if ownerID == "" {
		return false
	}
	name, err := windows.UTF16PtrFromString(`Global\` + winFallbackOwnerMutexPrefix + ownerID)
	if err != nil {
		return false
	}
	h, err := windows.OpenMutex(windows.SYNCHRONIZE, false, name)
	if err != nil {
		// An object owned by another account can exist without being accessible.
		return errors.Is(err, windows.ERROR_ACCESS_DENIED)
	}
	_ = windows.CloseHandle(h)
	return true
}

const physicalAdapterQuery = `Get-NetAdapter -IncludeHidden | Where-Object {
  $_.Name -ne $tun -and $_.InterfaceDescription -notlike '*Loopback*' -and $_.Name -notlike '*Loopback*'
}`

const listPhysicalAdaptersScript = `$ErrorActionPreference = 'Stop'
$tun = $env:ACKTIER_TUN_IFACE
$phys = @(` + physicalAdapterQuery + ` | Select-Object -ExpandProperty Name -Unique)
@{ adapters = @($phys) } | ConvertTo-Json -Depth 3 -Compress
`

const validateFallbackProfilesScript = `
function Assert-AckTierFallbackProfiles($adapters, $connections, $profiles, [int]$activeProfileTypes) {
  # NET_FW_PROFILE_TYPE2: use Windows' active profiles for adapters which have
  # no connection profile of their own (common for hidden virtual adapters).
  $activeCategories = @(
    if ($activeProfileTypes -band 1) { 'Domain' }
    if ($activeProfileTypes -band 2) { 'Private' }
    if ($activeProfileTypes -band 4) { 'Public' }
  )
  foreach ($adapter in $adapters) {
    $categories = @($connections | Where-Object { $_.InterfaceIndex -eq $adapter.ifIndex } | ForEach-Object {
      if ($_.NetworkCategory -eq 'DomainAuthenticated') { 'Domain' } else { [string]$_.NetworkCategory }
    })
    if ($categories.Count -eq 0) { $categories = $activeCategories }
    if ($categories.Count -eq 0) { throw "No active Windows Firewall profile for $($adapter.Name)" }
    foreach ($category in $categories) {
      $profile = @($profiles | Where-Object { $_.Name -eq $category })
      if ($profile.Count -ne 1 -or $profile[0].Enabled -ne 'True' -or
          $profile[0].AllowLocalFirewallRules -eq 'False' -or
          $profile[0].DisabledInterfaceAliases -contains $adapter.Name) {
        throw "Windows Firewall profile $category does not enforce local rules on $($adapter.Name)"
      }
    }
  }
}
`

const validateFallbackRuleScopeScript = `
function Test-AckTierFallbackRuleScope($rule, $port, $address, $app, $service, $interfaceType, $security) {
  return (
    [string]$port.LocalPort -eq 'Any' -and [string]$port.DynamicTarget -eq 'Any' -and
    [string]$address.LocalAddress -eq 'Any' -and [string]$address.RemoteAddress -eq 'Any' -and
    [string]$app.Program -eq 'Any' -and (-not $app.Package -or $app.Package -eq 'Any') -and
    -not $app.PolicyAppId -and -not $rule.PolicyAppId -and
    [string]$service.Service -eq 'Any' -and [string]$interfaceType.InterfaceType -eq 'Any' -and
    [string]$security.Authentication -eq 'NotRequired' -and [string]$security.Encryption -eq 'NotRequired' -and
    [string]$security.LocalUser -eq 'Any' -and [string]$security.RemoteUser -eq 'Any' -and
    [string]$security.RemoteMachine -eq 'Any' -and $security.OverrideBlockRules -eq $false
  )
}
`

const listFallbackRulesScript = `$ErrorActionPreference = 'Stop'
` + validateFallbackProfilesScript + validateFallbackRuleScopeScript + `
$store = 'PersistentStore'
if ($env:ACKTIER_ACTIVE_IFACES) {
  $store = 'ActiveStore'
  [string[]]$phys = ConvertFrom-Json -InputObject $env:ACKTIER_ACTIVE_IFACES
  $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
  $connections = @(Get-NetConnectionProfile)
  $tun = $env:ACKTIER_TUN_IFACE
  $up = @(` + physicalAdapterQuery + ` | Where-Object { $_.Status -eq 'Up' })
  foreach ($adapter in $up) {
    if ($phys -notcontains $adapter.Name) { throw "Unverified physical adapter $($adapter.Name)" }
  }
  $activeProfileTypes = (New-Object -ComObject HNetCfg.FwPolicy2).CurrentProfileTypes
  Assert-AckTierFallbackProfiles $up $connections $profiles $activeProfileTypes
}
$items = @()
$rules = @(Get-NetFirewallRule -PolicyStore $store | Where-Object {
  $_.Group -eq '` + winFallbackDNSGroup + `' -and $_.Description -like '` + winFallbackDNSDescPrefix + `*'
})
foreach ($r in $rules) {
  $validPolicy = ($r.Enabled -eq 'True' -and $r.Direction -eq 'Outbound' -and $r.Action -eq 'Block' -and $r.Profile -eq 'Any')
  if ($store -eq 'ActiveStore') {
    if (-not $validPolicy -or @($r.EnforcementStatus) -notcontains 'Full') { continue }
  }
  $pf = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $r -ErrorAction SilentlyContinue
  $if = Get-NetFirewallInterfaceFilter -AssociatedNetFirewallRule $r -ErrorAction SilentlyContinue
  if ($validPolicy) {
    $addresses = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $r
    $application = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $r
    $service = Get-NetFirewallServiceFilter -AssociatedNetFirewallRule $r
    $interfaceType = Get-NetFirewallInterfaceTypeFilter -AssociatedNetFirewallRule $r
    $security = Get-NetFirewallSecurityFilter -AssociatedNetFirewallRule $r
    $validPolicy = Test-AckTierFallbackRuleScope $r $pf $addresses $application $service $interfaceType $security
  }
  $proto = ''
  $ports = @()
  $aliases = @()
  if ($null -ne $pf) {
    $proto = [string]$pf.Protocol
    $ports = @(($pf.RemotePort -join ',') -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
  }
  if ($null -ne $if -and $null -ne $if.InterfaceAlias) {
    $aliases = @($if.InterfaceAlias)
  }
  $items += [PSCustomObject]@{
    DisplayName = [string]$r.DisplayName
    Description = [string]$r.Description
    Protocol    = $proto
    RemotePorts = @($ports)
    Interfaces  = @($aliases)
    Disabled    = (-not $validPolicy)
  }
}
@{ rules = @($items) } | ConvertTo-Json -Depth 4 -Compress
`

const installFallbackGenScript = `$ErrorActionPreference = 'Stop'
$owner = $env:ACKTIER_RULE_OWNER
$gen = $env:ACKTIER_RULE_GEN
$desc = $env:ACKTIER_RULE_DESC
$udpName = $env:ACKTIER_RULE_UDP
$tcpName = $env:ACKTIER_RULE_TCP
[string[]]$phys = ConvertFrom-Json -InputObject $env:ACKTIER_PHYS_IFACES
if ($phys.Count -eq 0) {
  throw 'no physical adapters provided for interface-scoped DNS fallback guard'
}
$existing = @(Get-NetFirewallRule -PolicyStore PersistentStore | Select-Object -ExpandProperty Name)
if ($existing -notcontains $udpName) {
  New-NetFirewallRule -PolicyStore PersistentStore -Name $udpName -DisplayName $udpName -Group '` + winFallbackDNSGroup + `' -Description $desc -Direction Outbound -Action Block -Profile Any -Protocol UDP -RemotePort 53,853 -InterfaceAlias $phys | Out-Null
}
if ($existing -notcontains $tcpName) {
  New-NetFirewallRule -PolicyStore PersistentStore -Name $tcpName -DisplayName $tcpName -Group '` + winFallbackDNSGroup + `' -Description $desc -Direction Outbound -Action Block -Profile Any -Protocol TCP -RemotePort 53,853 -InterfaceAlias $phys | Out-Null
}
`

const removeFallbackRulesScript = `$ErrorActionPreference = 'Stop'
[string[]]$names = ConvertFrom-Json -InputObject $env:ACKTIER_RULE_NAMES
if ($names.Count -eq 0) { exit 0 }
Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object {
  $_.Group -eq '` + winFallbackDNSGroup + `' -and $_.Description -like '` + winFallbackDNSDescPrefix + `*' -and
    $names -contains $_.DisplayName
} | Remove-NetFirewallRule -ErrorAction Stop
`

func runPowerShellFirewall(script string, extraEnv ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// Adapter aliases and firewall data go through JSON; Windows PowerShell
	// otherwise writes redirected output using the host's legacy code page.
	script = "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)\n" + script
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return strings.TrimSpace(string(out)), fmt.Errorf("powershell firewall: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

func listWindowsPhysicalAdapters(tunIface string) ([]string, error) {
	if strings.TrimSpace(tunIface) == "" {
		return nil, errors.New("tunnel interface name is required for interface-scoped DNS fallback guard")
	}
	out, err := runPowerShellFirewall(listPhysicalAdaptersScript, "ACKTIER_TUN_IFACE="+tunIface)
	if err != nil {
		return nil, err
	}
	var payload struct {
		Adapters jsonStringList `json:"adapters"`
	}
	if out != "" {
		if err := json.Unmarshal([]byte(out), &payload); err != nil {
			return nil, fmt.Errorf("parse physical adapters: %w", err)
		}
	}
	return normalizeAdapterList(payload.Adapters), nil
}

func listWindowsFallbackRules(tunIface string, activeAdapters []string) ([]winFallbackRuleInfo, error) {
	activeJSON := ""
	if len(activeAdapters) > 0 {
		data, err := json.Marshal(activeAdapters)
		if err != nil {
			return nil, err
		}
		activeJSON = string(data)
	}
	out, err := runPowerShellFirewall(listFallbackRulesScript, "ACKTIER_TUN_IFACE="+tunIface, "ACKTIER_ACTIVE_IFACES="+activeJSON)
	if err != nil {
		return nil, err
	}
	var payload struct {
		Rules []struct {
			DisplayName string         `json:"DisplayName"`
			Description string         `json:"Description"`
			Protocol    string         `json:"Protocol"`
			RemotePorts jsonStringList `json:"RemotePorts"`
			Interfaces  jsonStringList `json:"Interfaces"`
			Disabled    bool           `json:"Disabled"`
		} `json:"rules"`
	}
	if out != "" {
		if err := json.Unmarshal([]byte(out), &payload); err != nil {
			return nil, fmt.Errorf("parse fallback firewall rules: %w", err)
		}
	}
	res := make([]winFallbackRuleInfo, 0, len(payload.Rules))
	for _, r := range payload.Rules {
		ownerID, gen := parseFallbackDescription(r.Description)
		res = append(res, winFallbackRuleInfo{
			DisplayName: r.DisplayName,
			Description: r.Description,
			OwnerID:     ownerID,
			Gen:         gen,
			Protocol:    strings.ToUpper(strings.TrimSpace(r.Protocol)),
			RemotePorts: r.RemotePorts,
			Interfaces:  normalizeAdapterList(r.Interfaces),
			Disabled:    r.Disabled,
		})
	}
	return res, nil
}

func installWindowsFallbackGen(ownerID string, gen uint64, adapters []string) error {
	if len(adapters) == 0 {
		return errors.New("physical adapters required for fallback DNS guard")
	}
	adaptersJSON, err := json.Marshal(adapters)
	if err != nil {
		return err
	}
	udpName := fmt.Sprintf("%s %s-%d", winFallbackDNSUDPPrefix, ownerID, gen)
	tcpName := fmt.Sprintf("%s %s-%d", winFallbackDNSTCPPrefix, ownerID, gen)
	_, err = runPowerShellFirewall(
		installFallbackGenScript,
		"ACKTIER_RULE_OWNER="+ownerID,
		fmt.Sprintf("ACKTIER_RULE_GEN=%d", gen),
		"ACKTIER_RULE_DESC="+formatFallbackDescription(ownerID, gen),
		"ACKTIER_RULE_UDP="+udpName,
		"ACKTIER_RULE_TCP="+tcpName,
		"ACKTIER_PHYS_IFACES="+string(adaptersJSON),
	)
	return err
}

func removeWindowsFallbackRules(displayNames []string) error {
	if len(displayNames) == 0 {
		return nil
	}
	namesJSON, err := json.Marshal(displayNames)
	if err != nil {
		return err
	}
	_, err = runPowerShellFirewall(removeFallbackRulesScript, "ACKTIER_RULE_NAMES="+string(namesJSON))
	return err
}

type jsonStringList []string

func (l *jsonStringList) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*l = nil
		return nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var arr []string
		if err := json.Unmarshal(data, &arr); err != nil {
			return err
		}
		*l = arr
		return nil
	}
	var single string
	if err := json.Unmarshal(data, &single); err != nil {
		return err
	}
	if single != "" {
		*l = []string{single}
	}
	return nil
}
