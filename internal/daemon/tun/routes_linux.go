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
	d.preserveKillSwitch = plan.PreserveKillSwitch
	desired := baseRoutes(plan.Prefixes, d.name)
	if plan.Exit {
		desired[netip.PrefixFrom(netip.IPv4Unspecified(), 0)] = routeTarget{dev: d.name}
		desired[netip.PrefixFrom(netip.IPv6Unspecified(), 0)] = routeTarget{dev: d.name}
		for _, path := range exitLANPaths(plan) {
			if _, exists := desired[path.Prefix]; exists {
				continue
			}
			if iface, err := net.InterfaceByIndex(path.Interface); err == nil && iface.Name != d.name {
				target := routeTarget{dev: iface.Name, index: iface.Index}
				if !path.Connected() {
					target.gateway = path.Gateway
				}
				desired[path.Prefix] = target
			}
		}
	}
	if IPv6Disabled(d) {
		// Still install both fail-closed policy rules below: a physical
		// interface may support IPv6 even when this tunnel does not.
		desired.removeIPv6()
	}
	familyFlags := []string{"-4", "-6"}
	if ipv6StackUnavailable() {
		familyFlags = familyFlags[:1]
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
	var dnsGuardErr, strictGuardErr, policyErr error
	if plan.Exit {
		// Do this before probing/flushing the old route table or running
		// firewall commands. An absent capture route must not fall through.
		for i, family := range familyFlags {
			if err := installRule(family, failClosedRule); err != nil {
				policyErr = errors.Join(policyErr, err)
			} else {
				d.failClosed[i] = true
			}
			policyErr = errors.Join(policyErr, checkExitRuleOrder(family))
		}
	}
	if !d.routeRecovered {
		for i, family := range familyFlags {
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
		for i, family := range familyFlags {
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
		strictGuardErr = d.syncStrictExitGuard(plan)
	}
	if d.addressChanged || plan.Exit {
		if err := d.discardMissingRoutes(table, familyFlags, linuxnet.Command); err != nil {
			return errors.Join(policyErr, dnsGuardErr, err)
		}
		d.addressChanged = false
	}
	for i, family := range familyFlags {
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
		args := []string{family, "route", operation, p.String()}
		if target.gateway.IsValid() {
			args = append(args, "via", target.gateway.String())
		}
		args = append(args, "dev", target.dev, "table", table, "proto", linuxRouteProtocol)
		if target.gateway.IsValid() && operation != "del" {
			// The next hop was verified in the physical table, not the exit table.
			args = append(args, "onlink")
		}
		err := runRouteCommand("ip", args...)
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
	for i, family := range familyFlags {
		if !plan.Exit && !plan.PreserveKillSwitch {
			errs = errors.Join(errs, removeRule(family, failClosedRule, &d.failClosed[i]))
		}
		if families[i] {
			continue
		}
		errs = errors.Join(errs, removeRule(family, rule, &d.rules[i]), removeRule(family, markedRule, &d.marked[i]))
	}
	if !plan.Exit {
		errs = errors.Join(errs, d.syncDNSGuard(false), d.syncStrictExitGuard(plan))
	} else {
		errs = errors.Join(dnsGuardErr, strictGuardErr, policyErr, errs)
	}
	if errs == nil && len(desired) == 0 {
		errs = d.routeLock.Close()
		d.routeLock, d.routeRecovered, d.dnsGuardRecovered, d.strictGuardRecovered = nil, false, false, false
	}
	return errs
}

func (d *linuxTUN) discardMissingRoutes(table string, familyFlags []string, command func(string, string, ...string) (string, error)) error {
	cached := map[bool]bool{}
	for prefix := range d.routes {
		cached[prefix.Addr().Is4()] = true
	}
	for _, family := range familyFlags {
		ipv4 := family == "-4"
		if !cached[ipv4] {
			continue
		}
		args := []string{"-j", family, "route", "show", "table", table, "proto", linuxRouteProtocol}
		if !ipv4 {
			// Some kernels report an empty IPv6 table as a failed targeted dump.
			// Use numeric table IDs so configured table aliases cannot hide matches.
			args = []string{"-j", "-N", family, "route", "show", "table", "all", "proto", linuxRouteProtocol}
		}
		out, err := command("", "ip", args...)
		if err != nil && !linuxnet.Missing(err) {
			return err
		}
		var routes []struct{ Dst, Dev, Gateway, Table string }
		if out != "" {
			if err := json.Unmarshal([]byte(out), &routes); err != nil {
				return err
			}
		}
		seen := make(map[netip.Prefix]routeTarget, len(routes))
		for _, route := range routes {
			if !ipv4 && route.Table != table {
				continue
			}
			dst := route.Dst
			if dst == "default" {
				dst = "0.0.0.0/0"
				if family == "-6" {
					dst = "::/0"
				}
			}
			gateway, _ := netip.ParseAddr(route.Gateway)
			target := routeTarget{dev: route.Dev, gateway: gateway}
			if p, err := netip.ParsePrefix(dst); err == nil {
				seen[p] = target
			} else if addr, err := netip.ParseAddr(dst); err == nil {
				seen[netip.PrefixFrom(addr, addr.BitLen())] = target
			}
		}
		for prefix, target := range d.routes {
			if prefix.Addr().Is4() != ipv4 {
				continue
			}
			live, exists := seen[prefix]
			if !exists {
				delete(d.routes, prefix)
			} else if live.dev != target.dev || live.gateway != target.gateway {
				d.routes[prefix] = live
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
