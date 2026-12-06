package tun

import (
	"errors"
	"fmt"
	"net/netip"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func (d *windowsTUN) ConfigureAddresses(ipv4, ipv6 netip.Prefix) error {
	d.routeMu.Lock()
	defer d.routeMu.Unlock()
	update := func(family winipcfg.AddressFamily, address netip.Prefix) error {
		row, err := d.luid.IPInterface(family)
		if err != nil {
			return err
		}
		row.NLMTU = uint32(d.mtu)
		row.UseAutomaticMetric = false
		row.Metric = 0
		if err := row.Set(); err != nil {
			return err
		}
		var addresses []netip.Prefix
		if address.IsValid() {
			addresses = []netip.Prefix{netip.PrefixFrom(address.Addr(), address.Addr().BitLen())}
		}
		return d.luid.SetIPAddressesForFamily(family, addresses)
	}
	if IPv6Disabled(d) {
		return update(windows.AF_INET, ipv4)
	}
	return errors.Join(update(windows.AF_INET, ipv4), update(windows.AF_INET6, ipv6))
}

func (d *windowsTUN) SyncRoutes(desired []netip.Prefix) error {
	return d.SyncNetwork(RoutePlan{Prefixes: desired, PreserveKillSwitch: len(desired) == 0 && d.preserveKillSwitch})
}

func (d *windowsTUN) SyncNetwork(plan RoutePlan) error {
	d.routeMu.Lock()
	defer d.routeMu.Unlock()
	d.preserveKillSwitch = plan.PreserveKillSwitch
	var dnsGuardErr, exitGuardErr error
	if !d.dnsFallbackRecovered {
		if err := d.recoverFallbackDNSGuard(); err != nil {
			dnsGuardErr = err
		}
	}
	if plan.Exit {
		// Decouple WFP DNS guard failures from default-route capture so fail-closed
		// tunnel routes are always installed even if DNS guard initialization fails.
		dnsGuardErr = errors.Join(dnsGuardErr, d.syncDNSGuard(true))
		if dnsGuardErr != nil {
			// Without the primary WFP DNS guard, physical LAN exceptions could bypass
			// tunnel DNS. Fail closed by capturing LAN ranges into the tunnel too.
			plan.AllowLAN = false
			plan.ExitBypass = nil
		}
		if err := d.syncExitGuard(plan); err != nil {
			// A verified DNS fallback does not block other physical traffic.
			// Report a hard error even when the DNS fallback is active.
			exitGuardErr = fmt.Errorf("install WFP exit traffic guard: %w", err)
			plan.AllowLAN = false
			plan.ExitBypass = nil
		}
	}
	desired := captureRoutes(plan)
	if IPv6Disabled(d) && (!plan.Exit || exitGuardErr == nil) {
		desired.removeIPv6()
	}
	var drifted routeSet
	if plan.Exit {
		var err error
		drifted, err = d.invalidateDriftedWindowsRoutes(desired)
		if err != nil {
			return errors.Join(dnsGuardErr, exitGuardErr, err)
		}
	}
	addRoute := d.addRouteFn
	if addRoute == nil {
		addRoute = d.putWindowsRoute
	}
	deleteRoute := d.deleteRouteFn
	if deleteRoute == nil {
		deleteRoute = d.luid.DeleteRoute
	}
	err := d.routes.sync(desired, func(p netip.Prefix, _ routeTarget, _ bool) error {
		if err := addRoute(p, windowsOnLink(p), 0); err != nil {
			return fmt.Errorf("add Wintun route %s: %w", p, err)
		}
		return nil
	}, func(p netip.Prefix, _ routeTarget) error {
		err := deleteRoute(p, windowsOnLink(p))
		if err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return fmt.Errorf("remove Wintun route %s: %w", p, err)
		}
		return nil
	})
	if err != nil {
		// Keep ownership for teardown when a repair only partially succeeded.
		// The next live check can invalidate these entries again.
		for p, target := range drifted {
			if _, kept := d.routes[p]; !kept {
				d.routes[p] = target
			}
		}
	}
	if !plan.Exit {
		err = errors.Join(err, d.syncDNSGuard(false))
		exitGuardErr = d.syncExitGuard(plan)
	}
	return errors.Join(dnsGuardErr, exitGuardErr, err)
}

func windowsOnLink(prefix netip.Prefix) netip.Addr {
	if prefix.Addr().Is4() {
		return netip.IPv4Unspecified()
	}
	return netip.IPv6Unspecified()
}

func (d *windowsTUN) putWindowsRoute(prefix netip.Prefix, nextHop netip.Addr, metric uint32) error {
	if err := d.luid.AddRoute(prefix, nextHop, metric); !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return err
	}
	row, err := d.luid.Route(prefix, nextHop)
	if err != nil {
		return err
	}
	if row.Metric == metric {
		return nil
	}
	row.Metric = metric
	return row.Set()
}

func (d *windowsTUN) invalidateDriftedWindowsRoutes(desired routeSet) (routeSet, error) {
	list := d.listRoutesFn
	if list == nil {
		list = func() ([]winipcfg.MibIPforwardRow2, error) {
			return winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
		}
	}
	rows, err := list()
	if err != nil {
		return nil, fmt.Errorf("verify Wintun exit routes: %w", err)
	}
	found := make(map[netip.Prefix]bool, len(d.routes))
	for _, row := range rows {
		if row.InterfaceLUID != d.luid || row.Metric != 0 {
			continue
		}
		prefix := row.DestinationPrefix.Prefix()
		if prefix.IsValid() && row.NextHop.Addr() == windowsOnLink(prefix) {
			found[prefix.Masked()] = true
		}
	}
	drifted := make(routeSet)
	for prefix, target := range d.routes {
		if _, stillWanted := desired[prefix]; stillWanted && !found[prefix] {
			drifted[prefix] = target
			delete(d.routes, prefix)
		}
	}
	return drifted, nil
}
