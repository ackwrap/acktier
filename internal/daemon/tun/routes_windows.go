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
	return errors.Join(update(windows.AF_INET, ipv4), update(windows.AF_INET6, ipv6))
}

func (d *windowsTUN) SyncRoutes(desired []netip.Prefix) error {
	return d.SyncNetwork(RoutePlan{Prefixes: desired})
}

func (d *windowsTUN) SyncNetwork(plan RoutePlan) error {
	d.routeMu.Lock()
	defer d.routeMu.Unlock()
	if plan.Exit {
		if err := d.syncDNSGuard(true); err != nil {
			return err
		}
	}
	nextHop := func(p netip.Prefix) netip.Addr {
		if p.Addr().Is4() {
			return netip.IPv4Unspecified()
		}
		return netip.IPv6Unspecified()
	}
	err := d.routes.sync(captureRoutes(plan), func(p netip.Prefix, _ routeTarget, _ bool) error {
		if err := d.luid.AddRoute(p, nextHop(p), 0); err != nil && !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
			return fmt.Errorf("add Wintun route %s: %w", p, err)
		}
		return nil
	}, func(p netip.Prefix, _ routeTarget) error {
		err := d.luid.DeleteRoute(p, nextHop(p))
		if err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return fmt.Errorf("remove Wintun route %s: %w", p, err)
		}
		return nil
	})
	if !plan.Exit {
		err = errors.Join(err, d.syncDNSGuard(false))
	}
	return err
}
