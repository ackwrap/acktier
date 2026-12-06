//go:build linux

package tun

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/ackwrap/acktier/internal/daemon/linuxnet"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
)

const (
	exitStrictFirewallTable   = "acktier_exit_strict"
	exitStrictFirewallOwner   = "AckTier strict exit bypass guard"
	exitStrictFirewallTableL2 = "acktier_exit_strict_l2"
	exitStrictFirewallOwnerL2 = "AckTier strict exit L2 bypass guard"
	exitStrictIPTablesChain   = "ACKTIER_EXIT_STRICT"
)

var legacyStrictMark = linuxnet.NFTMark{Chain: "output", Source: "meta", Mask: underlay.SocketMark}

func (d *linuxTUN) ownedStrictGuard() (bool, error) {
	return linuxnet.OwnedTable("nft", exitStrictFirewallTable, exitStrictFirewallOwner, legacyStrictMark, "output")
}

func (d *linuxTUN) recoverStrictGuard() error {
	var errs error
	if _, err := d.dnsLookPath("nft"); err == nil {
		if owned, err := d.ownedStrictGuard(); err == nil {
			d.strictGuard = owned
		} else if !errors.Is(err, linuxnet.ErrForeignTable) {
			errs = errors.Join(errs, err)
		}
		if out, err := d.dnsOutput("nft", "list", "table", "netdev", exitStrictFirewallTableL2); err == nil &&
			strings.Contains(out, exitStrictFirewallOwnerL2) {
			d.strictGuardL2 = true
		}
	}
	for _, fam := range []struct {
		bin   string
		state *iptFamilyState
	}{
		{bin: "iptables", state: &d.strictGuardV4},
		{bin: "ip6tables", state: &d.strictGuardV6},
	} {
		if _, err := d.dnsLookPath(fam.bin); err != nil {
			continue
		}
		if err := d.dnsCmd(fam.bin, "-w", "-L", exitStrictIPTablesChain, "-n"); err == nil {
			fam.state.chainExists = true
		} else if !isIPTablesNotFound(err) {
			errs = errors.Join(errs, fmt.Errorf("%s inspect %s: %w", fam.bin, exitStrictIPTablesChain, err))
		}
	}
	d.strictGuardRecovered = errs == nil
	return errs
}

func (d *linuxTUN) syncStrictExitGuard(plan RoutePlan) error {
	var recoverErr error
	if !d.strictGuardRecovered {
		recoverErr = d.recoverStrictGuard()
	}
	active := plan.Exit && plan.BlockDirectBypass
	if !active {
		return errors.Join(recoverErr, d.removeStrictExitGuard())
	}

	if _, err := d.dnsLookPath("nft"); err == nil {
		nftErr := d.installNFTStrictGuard(plan)
		if nftErr == nil {
			remErr := d.removeIPTablesStrictGuard()
			return errors.Join(recoverErr, remErr)
		}
		// Fall back to iptables if nft installation fails (e.g. legacy kernel).
		iptErr := d.installIPTablesStrictGuard(plan)
		if iptErr == nil {
			return errors.Join(recoverErr, d.removeNFTStrictTables())
		}
		return errors.Join(recoverErr, nftErr, iptErr)
	}
	return errors.Join(recoverErr, d.installIPTablesStrictGuard(plan))
}

func (d *linuxTUN) removeStrictExitGuard() error {
	return errors.Join(d.removeNFTStrictTables(), d.removeIPTablesStrictGuard())
}

func (d *linuxTUN) removeNFTStrictTables() error {
	var errs error
	if d.strictGuard {
		if err := d.dnsCmd("nft", "delete", "table", "inet", exitStrictFirewallTable); err != nil && !missingLinuxRoute(err) {
			errs = errors.Join(errs, err)
		} else {
			d.strictGuard = false
			d.strictGuardProgram = ""
		}
	}
	if d.strictGuardL2 {
		if err := d.dnsCmd("nft", "delete", "table", "netdev", exitStrictFirewallTableL2); err != nil && !missingLinuxRoute(err) {
			errs = errors.Join(errs, err)
		} else {
			d.strictGuardL2 = false
			d.strictGuardL2Program = ""
		}
	}
	return errs
}

func buildNFTStrictOutputProgram(tunIndex int, v4, v6 []netip.Prefix) string {
	var b strings.Builder
	fmt.Fprintf(&b, "create table inet %s { comment %q; }\n", exitStrictFirewallTable, exitStrictFirewallOwner)
	fmt.Fprintf(&b, "add chain inet %s output { type filter hook output priority filter; policy accept; }\n", exitStrictFirewallTable)
	fmt.Fprintf(&b, "add rule inet %s output oifname \"lo\" return\n", exitStrictFirewallTable)
	fmt.Fprintf(&b, "add rule inet %s output oif %d return\n", exitStrictFirewallTable, tunIndex)
	fmt.Fprintf(&b, "add rule inet %s output meta mark & %#x != 0 return\n", exitStrictFirewallTable, underlay.SocketMark)
	fmt.Fprintf(&b, "add rule inet %s output udp sport 68 udp dport 67 return\n", exitStrictFirewallTable)
	fmt.Fprintf(&b, "add rule inet %s output udp sport 546 udp dport 547 return\n", exitStrictFirewallTable)
	fmt.Fprintf(&b, "add rule inet %s output icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } return\n", exitStrictFirewallTable)
	if len(v4) > 0 {
		fmt.Fprintf(&b, "add rule inet %s output ip daddr { %s } return\n", exitStrictFirewallTable, joinPrefixes(v4))
	}
	if len(v6) > 0 {
		fmt.Fprintf(&b, "add rule inet %s output ip6 daddr { %s } return\n", exitStrictFirewallTable, joinPrefixes(v6))
	}
	fmt.Fprintf(&b, "add rule inet %s output drop\n", exitStrictFirewallTable)
	return b.String()
}

func buildNFTStrictL2Program(ifaces []string, v4, v6 []netip.Prefix) string {
	if len(ifaces) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "create table netdev %s { comment %q; }\n", exitStrictFirewallTableL2, exitStrictFirewallOwnerL2)
	for i, ifName := range ifaces {
		chain := fmt.Sprintf("egress_%d", i)
		fmt.Fprintf(&b, "add chain netdev %s %s { type filter hook egress device %q priority 0; policy accept; }\n",
			exitStrictFirewallTableL2, chain, ifName)
		fmt.Fprintf(&b, "add rule netdev %s %s meta protocol != { ip, ip6 } accept\n", exitStrictFirewallTableL2, chain)
		fmt.Fprintf(&b, "add rule netdev %s %s meta mark & %#x != 0 accept\n", exitStrictFirewallTableL2, chain, underlay.SocketMark)
		fmt.Fprintf(&b, "add rule netdev %s %s udp sport 68 udp dport 67 accept\n", exitStrictFirewallTableL2, chain)
		fmt.Fprintf(&b, "add rule netdev %s %s udp sport 546 udp dport 547 accept\n", exitStrictFirewallTableL2, chain)
		fmt.Fprintf(&b, "add rule netdev %s %s icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept\n", exitStrictFirewallTableL2, chain)
		if len(v4) > 0 {
			fmt.Fprintf(&b, "add rule netdev %s %s ip daddr { %s } accept\n", exitStrictFirewallTableL2, chain, joinPrefixes(v4))
		}
		if len(v6) > 0 {
			fmt.Fprintf(&b, "add rule netdev %s %s ip6 daddr { %s } accept\n", exitStrictFirewallTableL2, chain, joinPrefixes(v6))
		}
		fmt.Fprintf(&b, "add rule netdev %s %s drop\n", exitStrictFirewallTableL2, chain)
	}
	return b.String()
}

func physicalUplinkInterfaces(plan RoutePlan, tunName string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, route := range plan.Physical {
		if route.Interface <= 0 {
			continue
		}
		iface, err := net.InterfaceByIndex(route.Interface)
		if err != nil || iface.Name == "" || iface.Name == tunName || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if !seen[iface.Name] {
			seen[iface.Name] = true
			out = append(out, iface.Name)
		}
	}
	slices.Sort(out)
	return out
}

func (d *linuxTUN) installNFTStrictGuard(plan RoutePlan) error {
	iface, err := net.InterfaceByName(d.name)
	if err != nil {
		return err
	}
	v4, v6 := strictExitBypassPrefixes(plan)
	program := buildNFTStrictOutputProgram(iface.Index, v4, v6)

	owned, err := d.ownedStrictGuard()
	if err != nil {
		return err
	}
	d.strictGuard = owned
	if !(d.strictGuard && d.strictGuardProgram == program) {
		script := program
		if d.strictGuard {
			script = "delete table inet " + exitStrictFirewallTable + "\n" + program
		}
		if _, err := linuxnet.Command(script, "nft", "-f", "-"); err != nil {
			return fmt.Errorf("install strict exit firewall: %w", err)
		}
		d.strictGuard = true
		d.strictGuardProgram = program
	}

	// Best-effort L2 netdev egress guard blocks raw AF_PACKET bypasses (e.g. nmap -sS / masscan)
	// on Linux >= 5.16 without failing on older kernels that lack netdev egress hook.
	l2Ifaces := physicalUplinkInterfaces(plan, d.name)
	l2Program := buildNFTStrictL2Program(l2Ifaces, v4, v6)
	if l2Program == "" {
		if d.strictGuardL2 {
			_ = d.dnsCmd("nft", "delete", "table", "netdev", exitStrictFirewallTableL2)
			d.strictGuardL2 = false
			d.strictGuardL2Program = ""
		}
		return nil
	}
	l2Exists := false
	if out, err := d.dnsOutput("nft", "list", "table", "netdev", exitStrictFirewallTableL2); err == nil &&
		strings.Contains(out, exitStrictFirewallOwnerL2) {
		l2Exists = true
	}
	if l2Exists && d.strictGuardL2Program == l2Program {
		d.strictGuardL2 = true
		return nil
	}
	l2Script := l2Program
	if l2Exists || d.strictGuardL2 {
		l2Script = "delete table netdev " + exitStrictFirewallTableL2 + "\n" + l2Program
	}
	if _, err := linuxnet.Command(l2Script, "nft", "-f", "-"); err != nil {
		if d.strictGuardL2 {
			_ = d.dnsCmd("nft", "delete", "table", "netdev", exitStrictFirewallTableL2)
			d.strictGuardL2 = false
			d.strictGuardL2Program = ""
		}
		log.Printf("[tun] strict L2 netdev egress guard unavailable (falling back to inet output only): %v", err)
		return nil
	}
	d.strictGuardL2 = true
	d.strictGuardL2Program = l2Program
	return nil
}

func (d *linuxTUN) installIPTablesStrictGuard(plan RoutePlan) error {
	v4, v6 := strictExitBypassPrefixes(plan)
	var errs error
	for _, fam := range []struct {
		bin      string
		prefixes []netip.Prefix
		isV6     bool
		state    *iptFamilyState
	}{
		{bin: "iptables", prefixes: v4, isV6: false, state: &d.strictGuardV4},
		{bin: "ip6tables", prefixes: v6, isV6: true, state: &d.strictGuardV6},
	} {
		if _, err := d.dnsLookPath(fam.bin); err != nil {
			if !fam.isV6 {
				errs = errors.Join(errs, fmt.Errorf("strict exit firewall requires nft or iptables: %w", err))
			}
			continue
		}
		_ = d.dnsCmd(fam.bin, "-w", "-N", exitStrictIPTablesChain)
		if err := d.dnsCmd(fam.bin, "-w", "-F", exitStrictIPTablesChain); err != nil {
			errs = errors.Join(errs, err)
			continue
		}
		fam.state.chainExists = true
		mark := fmt.Sprintf("%#x/%#x", underlay.SocketMark, underlay.SocketMark)
		add := func(args ...string) error {
			return d.dnsCmd(fam.bin, append([]string{"-w", "-A", exitStrictIPTablesChain}, args...)...)
		}
		var ruleErr error
		ruleErr = errors.Join(ruleErr,
			add("-o", "lo", "-j", "RETURN"),
			add("-o", d.name, "-j", "RETURN"),
			add("-m", "mark", "--mark", mark, "-j", "RETURN"),
		)
		if !fam.isV6 {
			ruleErr = errors.Join(ruleErr, add("-p", "udp", "--sport", "68", "--dport", "67", "-j", "RETURN"))
		} else {
			ruleErr = errors.Join(ruleErr,
				add("-p", "udp", "--sport", "546", "--dport", "547", "-j", "RETURN"),
				add("-p", "ipv6-icmp", "--icmpv6-type", "133", "-j", "RETURN"),
				add("-p", "ipv6-icmp", "--icmpv6-type", "135", "-j", "RETURN"),
				add("-p", "ipv6-icmp", "--icmpv6-type", "136", "-j", "RETURN"),
			)
		}
		for _, p := range fam.prefixes {
			ruleErr = errors.Join(ruleErr, add("-d", p.String(), "-j", "RETURN"))
		}
		ruleErr = errors.Join(ruleErr, add("-j", "DROP"))
		if ruleErr != nil {
			errs = errors.Join(errs, ruleErr)
			continue
		}
		if err := d.dnsCmd(fam.bin, "-w", "-C", "OUTPUT", "-j", exitStrictIPTablesChain); err != nil {
			if err := d.dnsCmd(fam.bin, "-w", "-I", "OUTPUT", "1", "-j", exitStrictIPTablesChain); err != nil {
				errs = errors.Join(errs, err)
				continue
			}
		}
		fam.state.hooked = true
		fam.state.rulesComplete = true
	}
	return errs
}

func (d *linuxTUN) removeIPTablesStrictGuard() error {
	var errs error
	for _, fam := range []struct {
		bin   string
		state *iptFamilyState
	}{
		{bin: "iptables", state: &d.strictGuardV4},
		{bin: "ip6tables", state: &d.strictGuardV6},
	} {
		if !fam.state.needsCleanup() {
			continue
		}
		if _, err := d.dnsLookPath(fam.bin); err != nil {
			continue
		}
		for i := 0; i < 8; i++ {
			if err := d.dnsCmd(fam.bin, "-w", "-D", "OUTPUT", "-j", exitStrictIPTablesChain); err != nil {
				if isIPTablesNotFound(err) {
					break
				}
				errs = errors.Join(errs, err)
				break
			}
		}
		_ = d.dnsCmd(fam.bin, "-w", "-F", exitStrictIPTablesChain)
		if err := d.dnsCmd(fam.bin, "-w", "-X", exitStrictIPTablesChain); err != nil && !isIPTablesNotFound(err) {
			errs = errors.Join(errs, err)
		} else {
			*fam.state = iptFamilyState{}
		}
	}
	return errs
}

func joinPrefixes(prefixes []netip.Prefix) string {
	parts := make([]string, len(prefixes))
	for i, p := range prefixes {
		parts[i] = p.String()
	}
	return strings.Join(parts, ", ")
}
