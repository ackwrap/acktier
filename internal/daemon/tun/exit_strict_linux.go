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
	live, err := d.readOwnedStrictTable("inet", exitStrictFirewallTable, exitStrictFirewallOwner)
	return live != "", err
}

func (d *linuxTUN) recoverStrictGuard() error {
	var errs error
	if _, err := d.dnsLookPath("nft"); err == nil {
		if owned, err := d.ownedStrictGuard(); err == nil {
			d.strictGuard = owned
		} else if !errors.Is(err, linuxnet.ErrForeignTable) {
			errs = errors.Join(errs, err)
		}
		if live, err := d.readStrictL2Table(); err == nil {
			d.strictGuardL2 = live != ""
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
	if plan.PreserveKillSwitch {
		return recoverErr
	}
	active := plan.Exit && (plan.BlockDirectBypass || plan.ExitNoFallback)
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
		owned, err := d.ownedStrictGuard()
		if err == nil && owned {
			err = d.dnsCmd("nft", "delete", "table", "inet", exitStrictFirewallTable)
		}
		if err != nil && !missingLinuxRoute(err) && !errors.Is(err, linuxnet.ErrForeignTable) {
			errs = errors.Join(errs, err)
		} else {
			d.strictGuard = false
			d.strictGuardProgram = ""
		}
	}
	if d.strictGuardL2 {
		errs = errors.Join(errs, d.removeStrictL2Table())
	}
	return errs
}

// Older nft versions omit table comments in JSON. In the native listing the
// table comment precedes all chain declarations; a rule comment is not ownership.
func (d *linuxTUN) readStrictL2Table() (string, error) {
	return d.readOwnedStrictTable("netdev", exitStrictFirewallTableL2, exitStrictFirewallOwnerL2)
}

func (d *linuxTUN) readOwnedStrictTable(family, name, owner string) (string, error) {
	out, err := d.dnsOutput("nft", "-n", "list", "table", family, name)
	if missingLinuxRoute(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	header, body, _ := strings.Cut(strings.TrimSpace(out), "\n")
	comment, _, _ := strings.Cut(strings.TrimSpace(body), "\n")
	if header != "table "+family+" "+name+" {" {
		return "", linuxnet.ErrForeignTable
	}
	if strings.TrimSuffix(strings.TrimSpace(comment), ";") == `comment "`+owner+`"` {
		return out, nil
	}
	if family == "inet" && !strings.HasPrefix(strings.TrimSpace(comment), "comment ") {
		owned, err := linuxnet.OwnedTable("nft", name, owner, legacyStrictMark, "output")
		if owned {
			return out, nil
		}
		return "", err
	}
	return "", linuxnet.ErrForeignTable
}

func (d *linuxTUN) removeStrictL2Table() error {
	live, err := d.readStrictL2Table()
	if err == nil && live != "" {
		err = d.dnsCmd("nft", "delete", "table", "netdev", exitStrictFirewallTableL2)
	}
	if err != nil && !missingLinuxRoute(err) && !errors.Is(err, linuxnet.ErrForeignTable) {
		return err
	}
	d.strictGuardL2 = false
	d.strictGuardL2Program, d.strictGuardL2Live = "", ""
	return nil
}

func (d *linuxTUN) readStrictOutputDigest(program string) ([32]byte, error) {
	out, err := d.dnsOutput("nft", "-j", "list", "table", "inet", exitStrictFirewallTable)
	if err != nil {
		return [32]byte{}, err
	}
	return linuxnet.NFTTableDigestWithLayout(out, exitStrictFirewallTable, exitStrictFirewallOwner,
		legacyStrictMark, strings.Count(program, "add rule "), "output")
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
	current := false
	if owned && d.strictGuardProgram == program {
		digest, err := d.readStrictOutputDigest(program)
		current = err == nil && digest == d.strictGuardDigest
	}
	if !current {
		script := program
		if d.strictGuard {
			script = "delete table inet " + exitStrictFirewallTable + "\n" + program
		}
		if _, err := linuxnet.Command(script, "nft", "-f", "-"); err != nil {
			return fmt.Errorf("install strict exit firewall: %w", err)
		}
		d.strictGuard = true
		d.strictGuardProgram = ""
		d.strictGuardDigest, err = d.readStrictOutputDigest(program)
		if err != nil {
			return fmt.Errorf("verify strict exit firewall: %w", err)
		}
		d.strictGuardProgram = program
	}

	// Best-effort L2 netdev egress guard blocks raw AF_PACKET bypasses (e.g. nmap -sS / masscan)
	// on Linux >= 5.16 without failing on older kernels that lack netdev egress hook.
	l2Ifaces := physicalUplinkInterfaces(plan, d.name)
	l2Program := buildNFTStrictL2Program(l2Ifaces, v4, v6)
	if l2Program == "" {
		if d.strictGuardL2 {
			return d.removeStrictL2Table()
		}
		return nil
	}
	live, err := d.readStrictL2Table()
	if err != nil {
		log.Printf("[tun] cannot inspect optional strict L2 guard: %v", err)
		return nil
	}
	d.strictGuardL2 = live != ""
	if d.strictGuardL2 && d.strictGuardL2Program == l2Program && live == d.strictGuardL2Live {
		return nil
	}
	l2Script := l2Program
	if d.strictGuardL2 {
		l2Script = "delete table netdev " + exitStrictFirewallTableL2 + "\n" + l2Program
	}
	if _, err := linuxnet.Command(l2Script, "nft", "-f", "-"); err != nil {
		log.Printf("[tun] strict L2 netdev egress guard unavailable (falling back to inet output only): %v", err)
		if d.strictGuardL2 {
			return d.removeStrictL2Table()
		}
		return nil
	}
	d.strictGuardL2 = true
	d.strictGuardL2Live, err = d.readStrictL2Table()
	if err != nil || d.strictGuardL2Live == "" {
		d.strictGuardL2Program = ""
		log.Printf("[tun] could not verify strict L2 egress guard after install: %v", err)
		return nil
	}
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
		if fam.isV6 && strictHostIPv6Unavailable() {
			continue
		}
		if err := d.commitStrictFamily(fam.bin, fam.prefixes, fam.isV6, fam.state); err != nil {
			errs = errors.Join(errs, fmt.Errorf("%s strict exit firewall: %w", fam.bin, err))
		}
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
			errs = errors.Join(errs, fmt.Errorf("remove %s strict exit firewall: %w", fam.bin, err))
			continue
		}
		if _, err := d.removeIPTablesChain(fam.bin, exitStrictIPTablesChain); err != nil {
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
