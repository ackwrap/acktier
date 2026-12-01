//go:build linux

package tun

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"

	"github.com/ackwrap/acktier/internal/daemon/linuxnet"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"golang.org/x/sys/unix"
)

const linuxRouteProtocol = "186"
const linuxRulePriority = "10520"
const linuxMarkedPriority = "10521"
const linuxFailClosedPriority = "10522"

func (d *linuxTUN) SyncRoutes(desired []netip.Prefix) error {
	return d.SyncNetwork(RoutePlan{Prefixes: desired})
}

func (d *linuxTUN) SyncNetwork(plan RoutePlan) error {
	d.routeMu.Lock()
	defer d.routeMu.Unlock()

	return d.syncNetworkLocked(plan)
}

func (d *linuxTUN) syncNetworkLocked(plan RoutePlan) error {
	desired := baseRoutes(plan.Prefixes, d.name)
	if plan.Exit {
		desired[netip.PrefixFrom(netip.IPv4Unspecified(), 0)] = routeTarget{dev: d.name}
		desired[netip.PrefixFrom(netip.IPv6Unspecified(), 0)] = routeTarget{dev: d.name}
		if plan.AllowLAN {
			for _, r := range plan.Physical {
				if r.Prefix.Bits() <= 0 || !r.Connected() || plan.Overlay.OverlapsOrSpecial(r.Prefix) || desired[r.Prefix].dev != "" {
					continue
				}
				if iface, err := net.InterfaceByIndex(r.Interface); err == nil && iface.Name != d.name {
					desired[r.Prefix] = routeTarget{dev: iface.Name, index: iface.Index}
				}
			}
		}
	}
	var families [2]bool
	for p := range desired {
		if p.Addr().Is4() {
			families[0] = true
		} else {
			families[1] = true
		}
	}

	table := strconv.Itoa(underlay.ExitRouteTable)
	mark := fmt.Sprintf("%#x/%#x", underlay.SocketMark, underlay.SocketMark)
	rule := []string{"pref", linuxRulePriority, "not", "fwmark", mark, "lookup", table, "protocol", linuxRouteProtocol}
	markedRule := []string{"pref", linuxMarkedPriority, "fwmark", mark, "lookup", "main", "protocol", linuxRouteProtocol}
	failClosedRule := []string{"pref", linuxFailClosedPriority, "not", "fwmark", mark, "unreachable", "protocol", linuxRouteProtocol}
	if d.routeLock == nil {
		var err error
		d.routeLock, err = linuxnet.Lock("routing")
		if err != nil {
			if len(desired) == 0 && errors.Is(err, unix.EWOULDBLOCK) {
				return nil // The installed policy may still belong to a live node.
			}
			return err
		}
	}
	var dnsGuardErr, policyErr error
	if plan.Exit {
		// Do this before probing/flushing the old route table or running
		// firewall commands. An absent capture route must not fall through.
		for i, family := range []string{"-4", "-6"} {
			if err := installRule(family, failClosedRule); err != nil {
				policyErr = errors.Join(policyErr, err)
			} else {
				d.failClosed[i] = true
			}
			policyErr = errors.Join(policyErr, checkExitRuleOrder(family))
		}
	}
	if !d.routeRecovered {
		for i, family := range []string{"-4", "-6"} {
			var err error
			d.rules[i], err = linuxnet.ExistingRule(family, rule)
			if err != nil && families[i] {
				return errors.Join(policyErr, err)
			}
			// TUN routes disappear with the old device. LAN exceptions
			// on other interfaces can outlive it.
			if d.rules[i] {
				err := runRouteCommand("ip", family, "route", "flush", "table", table, "proto", linuxRouteProtocol)
				if err != nil && !linuxnet.Missing(err) {
					return errors.Join(policyErr, err)
				}
			}
			d.marked[i], err = linuxnet.ExistingRule(family, markedRule)
			if err != nil && families[i] {
				return errors.Join(policyErr, err)
			}
			if !plan.Exit {
				exists, err := linuxnet.ExistingRule(family, failClosedRule)
				if err != nil && !linuxnet.Missing(err) && (families[i] || d.failClosed[i]) {
					return err
				}
				d.failClosed[i] = exists
			}
		}
		d.routeRecovered = true
	}
	if plan.Exit {
		// Re-verify live policy rules so externally deleted rules are detected and restored.
		for i, family := range []string{"-4", "-6"} {
			for _, entry := range []struct {
				spec      []string
				installed *bool
			}{
				{markedRule, &d.marked[i]},
				{rule, &d.rules[i]},
			} {
				exists, err := linuxnet.ExistingRule(family, entry.spec)
				if err != nil {
					policyErr = errors.Join(policyErr, err)
					continue
				}
				*entry.installed = exists
			}
		}
		// Decouple DNS firewall guard failures from default-route capture so
		// policy rules and fail-closed tunnel routes are still installed.
		dnsGuardErr = d.syncDNSGuard(true)
		if dnsGuardErr != nil {
			// Without the nft DNS guard, physical LAN bypass routes could allow
			// DNS queries to escape to LAN resolvers. Strip non-TUN bypasses.
			for p, target := range desired {
				if target.dev != d.name {
					delete(desired, p)
				}
			}
		}
	}
	if d.addressChanged || plan.Exit {
		if err := d.discardMissingRoutes(table); err != nil {
			return errors.Join(policyErr, dnsGuardErr, err)
		}
		d.addressChanged = false
	}
	for i, family := range []string{"-4", "-6"} {
		if !families[i] {
			continue
		}
		if !d.marked[i] {
			if err := installRule(family, markedRule); err != nil {
				return errors.Join(policyErr, dnsGuardErr, err)
			}
			d.marked[i] = true
		}
		if !d.rules[i] {
			if err := installRule(family, rule); err != nil {
				return errors.Join(policyErr, dnsGuardErr, err)
			}
			d.rules[i] = true
		}
	}
	mutate := func(operation string, p netip.Prefix, target routeTarget) error {
		family := "-4"
		if p.Addr().Is6() {
			family = "-6"
		}
		err := runRouteCommand("ip", family, "route", operation, p.String(), "dev", target.dev, "table", table, "proto", linuxRouteProtocol)
		if operation == "del" && missingLinuxRoute(err) {
			return nil
		}
		return err
	}
	errs := d.routes.sync(desired, func(p netip.Prefix, target routeTarget, replaced bool) error {
		if replaced {
			return mutate("replace", p, target)
		}
		return mutate("add", p, target)
	}, func(p netip.Prefix, target routeTarget) error {
		return mutate("del", p, target)
	})
	for i, family := range []string{"-4", "-6"} {
		if !plan.Exit {
			errs = errors.Join(errs, removeRule(family, failClosedRule, &d.failClosed[i]))
		}
		if families[i] {
			continue
		}
		errs = errors.Join(errs, removeRule(family, rule, &d.rules[i]), removeRule(family, markedRule, &d.marked[i]))
	}
	if !plan.Exit {
		errs = errors.Join(errs, d.syncDNSGuard(false))
	} else {
		errs = errors.Join(dnsGuardErr, policyErr, errs)
	}
	if errs == nil && len(desired) == 0 {
		errs = d.routeLock.Close()
		d.routeLock, d.routeRecovered, d.dnsGuardRecovered = nil, false, false
	}
	return errs
}

func (d *linuxTUN) discardMissingRoutes(table string) error {
	for _, family := range []string{"-4", "-6"} {
		out, err := linuxnet.Command("", "ip", "-j", family, "route", "show", "table", table, "proto", linuxRouteProtocol)
		if err != nil && !linuxnet.Missing(err) {
			return err
		}
		var routes []struct{ Dst, Dev string }
		if out != "" {
			if err := json.Unmarshal([]byte(out), &routes); err != nil {
				return err
			}
		}
		seen := make(map[netip.Prefix]string, len(routes))
		for _, route := range routes {
			dst := route.Dst
			if dst == "default" {
				dst = "0.0.0.0/0"
				if family == "-6" {
					dst = "::/0"
				}
			}
			if p, err := netip.ParsePrefix(dst); err == nil {
				seen[p] = route.Dev
			} else if addr, err := netip.ParseAddr(dst); err == nil {
				seen[netip.PrefixFrom(addr, addr.BitLen())] = route.Dev
			}
		}
		for prefix, target := range d.routes {
			if prefix.Addr().Is4() == (family == "-4") && seen[prefix] != target.dev {
				delete(d.routes, prefix)
			}
		}
	}
	return nil
}

func installRule(family string, rule []string) error {
	exists, err := linuxnet.ExistingRule(family, rule)
	if err != nil || exists {
		return err
	}
	return runRouteCommand("ip", append([]string{family, "rule", "add"}, rule...)...)
}

func removeRule(family string, rule []string, installed *bool) error {
	if !*installed {
		return nil
	}
	err := runRouteCommand("ip", append([]string{family, "rule", "del"}, rule...)...)
	if err == nil || missingLinuxRoute(err) {
		*installed = false
		return nil
	}
	return err
}

func missingLinuxRoute(err error) bool {
	return linuxnet.Missing(err)
}
