package tun

import (
	"errors"
	"net/netip"
	"strings"
)

func (d *darwinTUN) SyncRoutes(desired []netip.Prefix) error {
	return d.SyncNetwork(RoutePlan{Prefixes: desired})
}

func (d *darwinTUN) SyncNetwork(plan RoutePlan) error {
	d.routeMu.Lock()
	defer d.routeMu.Unlock()
	d.preserveKillSwitch = plan.PreserveKillSwitch
	if err := d.hosts.prepare(plan.Exit); err != nil {
		return err
	}
	if plan.Exit {
		if err := d.syncDarwinScopes(plan.Physical, plan.Overlay); err != nil {
			return err
		}
	}
	mutate := func(operation string, p netip.Prefix) error {
		family := "-inet"
		if p.Addr().Is6() {
			family = "-inet6"
		}
		kind, dst := "-net", p.String()
		if p.IsSingleIP() {
			kind, dst = "-host", p.Addr().String()
		}
		err := runRouteCommand("route", "-n", operation, family, kind, dst, "-interface", d.name)
		if operation == "delete" && err != nil && (strings.Contains(err.Error(), "not in table") ||
			strings.Contains(err.Error(), "No such process")) {
			return nil
		}
		return err
	}
	err := d.routes.sync(captureRoutes(plan), func(p netip.Prefix, _ routeTarget, replace bool) error {
		if replace {
			return mutate("change", p)
		}
		err := mutate("add", p)
		if err == nil || !plan.Exit || !p.IsSingleIP() || !strings.Contains(err.Error(), "File exists") {
			return err
		}
		if err := d.hosts.displace(p); err != nil {
			return err
		}
		if err := mutate("add", p); err != nil {
			return errors.Join(err, d.hosts.restore(p))
		}
		return nil
	}, func(p netip.Prefix, _ routeTarget) error {
		return mutate("delete", p)
	})
	err = errors.Join(err, d.hosts.releaseUnused(d.routes))
	err = errors.Join(err, d.syncStrictExitGuard(plan))
	if !plan.Exit {
		err = errors.Join(err, d.syncDarwinScopes(nil, plan.Overlay))
		if err == nil && d.hosts.lock != nil {
			err = d.hosts.lock.Close()
			d.hosts.lock = nil
		}
	}
	return err
}
