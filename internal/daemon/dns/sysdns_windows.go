package dns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

type windowsDNSAdapter interface {
	getDNS() (v4, v6 []netip.Addr, err error)
	setDNS(v4, v6 []netip.Addr) error
	exists() (bool, error)
}

type SystemDNS struct {
	resolverTarget
	rule    string
	iface   string
	lock    windows.Handle
	checked bool
	applied netip.Addr

	adapter windowsDNSAdapter
	prevV4  []netip.Addr
	prevV6  []netip.Addr

	lookupAdapter func(string) (windowsDNSAdapter, error)
	enableNRPT    func() (string, error)
	disableNRPT   func(string) error
	acquireLock   func() (windows.Handle, error)
	releaseLock   func(windows.Handle) error
	flushCache    func()
}

const nrptComment = "AckTier managed exit resolver"

const nrptRuleMatch = `$_.DisplayName -eq 'AckTier Exit DNS' -and @($_.Namespace).Count -eq 1 -and
    $_.Namespace -contains '.' -and ($_.Comment -eq '` + nrptComment + `' -or
    [string]$_.NameServers -eq '100.100.100.100')`

var (
	errNRPTInUse           = errors.New("another AckTier process owns the system DNS policy")
	dnsapiDLL              = windows.NewLazySystemDLL("dnsapi.dll")
	procFlushResolverCache = dnsapiDLL.NewProc("DnsFlushResolverCache")
)

func lockNRPT() (windows.Handle, error) {
	lock, err := windows.CreateEvent(nil, 0, 0, windows.StringToUTF16Ptr(`Global\AckTierExitDNS`))
	if err != nil {
		if lock != 0 {
			_ = windows.CloseHandle(lock)
		}
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return 0, errNRPTInUse
		}
		return 0, err
	}
	return lock, nil
}

func (d *SystemDNS) Enable(iface string) error {
	if d.rule != "" {
		if iface != "" {
			d.iface = iface
		}
		return d.Refresh()
	}
	lock, err := d.lockFn()()
	if err != nil {
		return err
	}
	d.checked = false
	// A previous activation may have failed to restore the adapter. Finish
	// that rollback before taking a new snapshot of its DNS configuration.
	if err := d.restoreAdapter(); err != nil {
		return errors.Join(err, d.unlockFn()(lock))
	}
	d.iface = iface
	if err := d.configureAdapter(iface); err != nil {
		return errors.Join(err, d.restoreAdapter(), d.unlockFn()(lock))
	}
	name, err := d.enableNRPTFn()()
	if err == nil && name == "" {
		err = errors.New("NRPT configuration returned no rule name")
	}
	if err != nil {
		return errors.Join(err, d.restoreAdapter(), d.unlockFn()(lock))
	}
	d.rule, d.lock = name, lock
	d.applied = d.resolverAddr()
	d.flushFn()()
	return nil
}

func (d *SystemDNS) Refresh() error {
	if d.rule == "" {
		return nil
	}
	changed := d.applied != d.resolverAddr()
	if changed {
		name, err := d.enableNRPTFn()()
		if err != nil {
			return err
		}
		if name == "" {
			return errors.New("updating exit DNS returned no NRPT rule name")
		}
		d.rule, d.applied = name, d.resolverAddr()
	}
	if d.adapter == nil {
		if d.iface == "" {
			if changed {
				d.flushFn()()
			}
			return nil
		}
		if err := d.configureAdapter(d.iface); err != nil {
			return errors.Join(err, d.restoreAdapter())
		}
		d.flushFn()()
		return nil
	}
	v4, v6, err := d.adapter.getDNS()
	if err != nil {
		return err
	}
	wantV4 := []netip.Addr{d.resolverAddr()}
	if slices.Equal(v4, wantV4) && len(v6) == 0 {
		if changed {
			d.flushFn()()
		}
		return nil
	}
	if err := d.adapter.setDNS(wantV4, nil); err != nil {
		return err
	}
	d.flushFn()()
	return nil
}

const addExitNRPT = `$ErrorActionPreference = 'Stop'
$server = $env:ACKTIER_EXIT_RESOLVER
if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig') { throw 'Group Policy DNS client NRPT overrides local DNS policy' }
 $rules = @(Get-DnsClientNrptRule | Where-Object { $_.Namespace -contains '.' })
 $owned = @($rules | Where-Object { ` + nrptRuleMatch + ` })
 if ($rules.Count -ne $owned.Count -or $owned.Count -gt 1) { throw 'An existing NRPT rule already manages the default DNS namespace' }
 if ($owned.Count -eq 1) {
   if ([string]$owned[0].NameServers -ne $server) {
     Set-DnsClientNrptRule -Name $owned[0].Name -NameServers $server -Comment '` + nrptComment + `'
   }
   $owned[0].Name
   return
 }
 (Add-DnsClientNrptRule -Namespace '.' -NameServers $server -DisplayName 'AckTier Exit DNS' -Comment '` + nrptComment + `' -PassThru).Name`

const removeExitNRPT = `$ErrorActionPreference = 'Stop'
$id = $env:ACKTIER_NRPT_RULE
$owned = @(Get-DnsClientNrptRule | Where-Object { (` + nrptRuleMatch + `) -and (!$id -or $_.Name -eq $id) })
if ($owned.Count -gt 0) { $owned | Remove-DnsClientNrptRule -Force }`

func (d *SystemDNS) Disable() error {
	if d.checked && d.rule == "" && d.adapter == nil {
		return nil
	}
	var nrptErr error
	lock := d.lock
	needNRPT := !d.checked || d.rule != ""
	if needNRPT && lock == 0 {
		var err error
		lock, err = d.lockFn()()
		if errors.Is(err, errNRPTInUse) {
			needNRPT = false // An active exit still owns the global NRPT rule.
		} else if err != nil {
			return err
		}
	}
	if needNRPT {
		// With no ID, this is a fresh process cleaning up only AckTier's rule
		// after the former owner closed or crashed.
		nrptErr = d.disableNRPTFn()(d.rule)
	}
	hadAdapter := d.adapter != nil
	adapterErr := d.restoreAdapter()
	var closeErr error
	if lock != 0 {
		d.rule, d.lock = "", 0
		d.applied = netip.Addr{}
		closeErr = d.unlockFn()(lock)
	}
	if needNRPT || (hadAdapter && adapterErr == nil) {
		d.flushFn()()
	}
	if err := errors.Join(nrptErr, adapterErr, closeErr); err != nil {
		return err
	}
	d.iface = ""
	// Skipping NRPT cleanup while another owner holds the lock does not
	// rule out an orphan that a later call will need to remove.
	d.checked = d.checked || needNRPT
	return nil
}

func (d *SystemDNS) configureAdapter(iface string) error {
	if iface == "" {
		return nil
	}
	adapter, err := d.lookupAdapterFn()(iface)
	if err != nil {
		return fmt.Errorf("find adapter %q for exit DNS: %w", iface, err)
	}
	if adapter == nil {
		return fmt.Errorf("find adapter %q for exit DNS: %w", iface, windows.ERROR_NOT_FOUND)
	}
	v4, v6, err := adapter.getDNS()
	if err != nil {
		return fmt.Errorf("read adapter %q DNS: %w", iface, err)
	}
	// IPv4 and IPv6 are written separately, so either may already have
	// changed when setDNS fails.
	d.adapter, d.prevV4, d.prevV6 = adapter, v4, v6
	if err := adapter.setDNS([]netip.Addr{d.resolverAddr()}, nil); err != nil {
		return fmt.Errorf("configure adapter %q exit DNS: %w", iface, err)
	}
	return nil
}

func (d *SystemDNS) restoreAdapter() error {
	if d.adapter == nil {
		return nil
	}
	present, err := d.adapter.exists()
	if err != nil && !missingWindowsAdapter(err) {
		return fmt.Errorf("inspect adapter %q DNS state: %w", d.iface, err)
	}
	if present {
		if err := d.adapter.setDNS(d.prevV4, d.prevV6); err != nil && !missingWindowsAdapter(err) {
			return fmt.Errorf("restore adapter %q DNS: %w", d.iface, err)
		}
	}
	d.adapter, d.prevV4, d.prevV6 = nil, nil, nil
	return nil
}

func missingWindowsAdapter(err error) bool {
	return errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_NOT_FOUND)
}

type winipcfgAdapter struct {
	luid winipcfg.LUID
}

func findWinipcfgAdapter(iface string) (windowsDNSAdapter, error) {
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagDefault)
	if err != nil {
		return nil, err
	}
	for _, a := range adapters {
		if strings.EqualFold(a.FriendlyName(), iface) {
			return winipcfgAdapter{luid: a.LUID}, nil
		}
	}
	return nil, nil
}

func (a winipcfgAdapter) exists() (bool, error) {
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagDefault)
	if err != nil {
		return false, err
	}
	for _, cur := range adapters {
		if cur.LUID == a.luid {
			return true, nil
		}
	}
	return false, nil
}

func (a winipcfgAdapter) getDNS() (v4, v6 []netip.Addr, err error) {
	servers, err := a.luid.DNS()
	if err != nil {
		return nil, nil, err
	}
	for _, s := range servers {
		s = s.Unmap()
		switch {
		case s.Is4():
			v4 = append(v4, s)
		case s.Is6():
			v6 = append(v6, s)
		}
	}
	return v4, v6, nil
}

func (a winipcfgAdapter) setDNS(v4, v6 []netip.Addr) error {
	return errors.Join(
		a.luid.SetDNS(windows.AF_INET, v4, nil),
		a.luid.SetDNS(windows.AF_INET6, v6, nil),
	)
}

func (d *SystemDNS) defaultEnableNRPT() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", addExitNRPT)
	cmd.Env = append(cmd.Environ(), "ACKTIER_EXIT_RESOLVER="+d.resolverAddr().String())
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("configure AckTier DNS policy: %w: %s", err, out)
	}
	return strings.TrimSpace(string(out)), nil
}

func defaultDisableNRPT(rule string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", removeExitNRPT)
	cmd.Env = append(cmd.Environ(), "ACKTIER_NRPT_RULE="+rule)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("remove AckTier DNS policy: %w: %s", err, out)
	}
	return nil
}

func flushWindowsDNSCache() {
	if procFlushResolverCache.Find() == nil {
		_, _, _ = procFlushResolverCache.Call()
	}
}

func (d *SystemDNS) lookupAdapterFn() func(string) (windowsDNSAdapter, error) {
	if d.lookupAdapter != nil {
		return d.lookupAdapter
	}
	return findWinipcfgAdapter
}

func (d *SystemDNS) enableNRPTFn() func() (string, error) {
	if d.enableNRPT != nil {
		return d.enableNRPT
	}
	return d.defaultEnableNRPT
}

func (d *SystemDNS) disableNRPTFn() func(string) error {
	if d.disableNRPT != nil {
		return d.disableNRPT
	}
	return defaultDisableNRPT
}

func (d *SystemDNS) lockFn() func() (windows.Handle, error) {
	if d.acquireLock != nil {
		return d.acquireLock
	}
	return lockNRPT
}

func (d *SystemDNS) unlockFn() func(windows.Handle) error {
	if d.releaseLock != nil {
		return d.releaseLock
	}
	return windows.CloseHandle
}

func (d *SystemDNS) flushFn() func() {
	if d.flushCache != nil {
		return d.flushCache
	}
	return flushWindowsDNSCache
}
