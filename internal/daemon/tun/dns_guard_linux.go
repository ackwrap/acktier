//go:build linux

package tun

import (
	"errors"
	"fmt"
	"net"
	"os/exec"
	"slices"
	"strings"

	"github.com/ackwrap/acktier/internal/daemon/linuxnet"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
)

const exitDNSFirewallTable = "acktier_exit_dns"
const exitDNSFirewallOwner = "AckTier system exit DNS"
const exitDNSIPTablesChain = "ACKTIER_EXIT_DNS"
const exitDNSIPTablesStagingChain = "ACKTIER_EXIT_DNS_NEW"

var legacyDNSMark = linuxnet.NFTMark{Chain: "output", Source: "meta", Mask: underlay.SocketMark}

func (d *linuxTUN) dnsCmd(bin string, args ...string) error {
	if d.dnsCmdFn != nil {
		return d.dnsCmdFn(bin, args...)
	}
	return runRouteCommand(bin, args...)
}

func (d *linuxTUN) dnsOutput(bin string, args ...string) (string, error) {
	if d.dnsOutputFn != nil {
		return d.dnsOutputFn(bin, args...)
	}
	return linuxnet.Command("", bin, args...)
}

func (d *linuxTUN) dnsLookPath(bin string) (string, error) {
	if d.dnsLookPathFn != nil {
		return d.dnsLookPathFn(bin)
	}
	return exec.LookPath(bin)
}

func (d *linuxTUN) ownedDNSGuard() (bool, error) {
	if d.nftOwnedFn != nil {
		return d.nftOwnedFn()
	}
	return linuxnet.OwnedTable("nft", exitDNSFirewallTable, exitDNSFirewallOwner, legacyDNSMark, "output")
}

func isIPTablesNotFound(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "no chain/target/match") ||
		strings.Contains(msg, "does not exist") ||
		strings.Contains(msg, "bad rule")
}

func (d *linuxTUN) recoverDNSGuard() (iptErr, nftErr error) {
	// Claim any surviving owned iptables/ip6tables canonical or staging chains
	// left by a crashed daemon. Enable rebuilds a canonical chain from scratch.
	for _, fam := range []struct {
		bin   string
		state *iptFamilyState
	}{
		{bin: "iptables", state: &d.dnsGuardV4},
		{bin: "ip6tables", state: &d.dnsGuardV6},
	} {
		if _, err := d.dnsLookPath(fam.bin); err != nil {
			continue
		}
		for _, chain := range []string{exitDNSIPTablesChain, exitDNSIPTablesStagingChain} {
			if err := d.dnsCmd(fam.bin, "-w", "-L", chain, "-n"); err != nil {
				if !isIPTablesNotFound(err) {
					iptErr = errors.Join(iptErr, fmt.Errorf("%s inspect %s: %w", fam.bin, chain, err))
				}
			} else if chain == exitDNSIPTablesChain {
				fam.state.chainExists = true
			} else {
				fam.state.stagingExists = true
			}
		}
	}
	// Ordinary overlay use does not require nftables.
	if _, err := d.dnsLookPath("nft"); err == nil {
		owned, err := d.ownedDNSGuard()
		if err == nil {
			d.dnsGuard = owned
		} else if !errors.Is(err, linuxnet.ErrForeignTable) {
			nftErr = errors.Join(nftErr, err)
		}
	}
	d.dnsGuardRecovered = iptErr == nil && nftErr == nil
	return iptErr, nftErr
}

func (d *linuxTUN) verifyNFTDNSGuard() bool {
	if d.nftVerifyFn != nil {
		return d.nftVerifyFn()
	}
	digest, err := d.readNFTDNSGuard()
	return err == nil && digest == d.dnsGuardDigest
}

func (d *linuxTUN) readNFTDNSGuard() ([32]byte, error) {
	out, err := d.dnsOutput("nft", "-j", "list", "table", "inet", exitDNSFirewallTable)
	if err != nil {
		return [32]byte{}, err
	}
	return linuxnet.NFTTableDigestWithLayout(out, exitDNSFirewallTable, exitDNSFirewallOwner, legacyDNSMark, 5, "output")
}

// isIPTablesHookFirst inspects OUTPUT via `iptables -w -S OUTPUT` and reports
// whether ACKTIER_EXIT_DNS is present and positioned as the VERY FIRST rule
// (ensuring no earlier ACCEPT rule in OUTPUT can bypass our DNS block).
func (d *linuxTUN) isIPTablesHookFirst(bin string) (first, present bool, err error) {
	out, err := d.dnsOutput(bin, "-w", "-S", "OUTPUT")
	if err != nil {
		return false, false, err
	}
	want := "-A OUTPUT -j " + exitDNSIPTablesChain
	seenRule := false
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if !strings.HasPrefix(line, "-A OUTPUT ") {
			continue
		}
		if line == want {
			present = true
			if !seenRule {
				first = true
			}
		}
		seenRule = true
	}
	return first, present, nil
}

// verifyIPTablesDNSGuard confirms ACKTIER_EXIT_DNS is the FIRST rule in OUTPUT
// and retains all required allow/reject rules (catching firewall reloads & jump drift).
func (d *linuxTUN) verifyIPTablesDNSGuard(bin string) bool {
	first, _, err := d.isIPTablesHookFirst(bin)
	if err != nil || !first {
		return false
	}
	out, err := d.dnsOutput(bin, "-w", "-S", exitDNSIPTablesChain)
	if err != nil {
		return false
	}
	var rules []string
	udpDefault := "icmp-port-unreachable"
	if bin == "ip6tables" {
		udpDefault = "icmp6-port-unreachable"
	}
	for line := range strings.Lines(out) {
		fields := strings.Fields(line)
		if len(fields) == 0 || (len(fields) == 2 && fields[0] == "-N" && fields[1] == exitDNSIPTablesChain) {
			continue
		}
		rule := strings.Join(fields, " ")
		// xtables can print implicit protocol matches and reject codes.
		rule = strings.ReplaceAll(rule, " -p udp -m udp --dport ", " -p udp --dport ")
		rule = strings.ReplaceAll(rule, " -p tcp -m tcp --dport ", " -p tcp --dport ")
		if strings.Contains(rule, " -p udp ") {
			rule = strings.TrimSuffix(rule, " --reject-with "+udpDefault)
		}
		rule = strings.Replace(rule, " -o "+d.name+" -j RETURN", " -o "+quoteIPTablesInterface(d.name)+" -j RETURN", 1)
		rules = append(rules, rule)
	}
	return slices.Equal(rules, d.iptablesDNSRules())
}

func quoteIPTablesInterface(name string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(name) + `"`
}

func (d *linuxTUN) iptablesDNSRules() []string {
	chain := "-A " + exitDNSIPTablesChain
	mark := underlay.SocketMark
	return []string{
		chain + " -o lo -j RETURN",
		chain + " -o " + quoteIPTablesInterface(d.name) + " -j RETURN",
		fmt.Sprintf("%s -m mark --mark %#x/%#x -j RETURN", chain, mark, mark),
		chain + " -p udp --dport 53 -j REJECT",
		chain + " -p tcp --dport 53 -j REJECT --reject-with tcp-reset",
		chain + " -p udp --dport 853 -j REJECT",
		chain + " -p tcp --dport 853 -j REJECT --reject-with tcp-reset",
	}
}

func (d *linuxTUN) installNFTDNSGuard() error {
	if d.nftInstallFn != nil {
		return d.nftInstallFn()
	}
	// An interface-bound resolver can still send through a physical link.
	// Check actual output packets so LAN bypass and socket routing cannot
	// send DNS there. Allow tunnel traffic, local stubs and AckTier underlay.
	iface, err := net.InterfaceByName(d.name)
	if err != nil {
		return err
	}
	owned, err := d.ownedDNSGuard()
	if err != nil {
		return err
	}
	d.dnsGuard = owned
	rules := fmt.Sprintf(`
create table inet %[1]s { comment %[4]q; }
add chain inet %[1]s output { type filter hook output priority filter; policy accept; }
add rule inet %[1]s output oifname "lo" return
add rule inet %[1]s output oif %[2]d return
add rule inet %[1]s output meta mark & %#[3]x != 0 return
add rule inet %[1]s output udp dport { 53, 853 } reject
add rule inet %[1]s output tcp dport { 53, 853 } reject with tcp reset
`, exitDNSFirewallTable, iface.Index, underlay.SocketMark, exitDNSFirewallOwner)
	if owned {
		rules = "delete table inet " + exitDNSFirewallTable + "\n" + rules
	}
	_, err = linuxnet.Command(rules, "nft", "-f", "-")
	if err != nil {
		return err
	}
	d.dnsGuard = true
	d.dnsGuardDigest, err = d.readNFTDNSGuard()
	return err
}

func (d *linuxTUN) syncDNSGuard(active bool) error {
	var iptRecoverErr, nftRecoverErr error
	if !d.dnsGuardRecovered {
		iptRecoverErr, nftRecoverErr = d.recoverDNSGuard()
	}
	if !active {
		if !d.dnsGuard && !d.dnsGuardV4.needsCleanup() && !d.dnsGuardV6.needsCleanup() {
			return errors.Join(iptRecoverErr, nftRecoverErr)
		}
		var nftErr, iptErr error
		if d.dnsGuard {
			err := d.dnsCmd("nft", "delete", "table", "inet", exitDNSFirewallTable)
			if err != nil && !missingLinuxRoute(err) {
				nftErr = err
			} else {
				d.dnsGuard, d.dnsCurrent = false, false
			}
		}
		iptErr = d.removeIPTablesDNSGuard()
		return errors.Join(iptRecoverErr, nftRecoverErr, nftErr, iptErr)
	}

	// Re-verify live kernel nft guard instead of trusting cached dnsCurrent;
	// a host firewall reload can remove the table without touching routes.
	if d.dnsCurrent {
		if d.verifyNFTDNSGuard() {
			remErr := d.removeIPTablesDNSGuard()
			return errors.Join(iptRecoverErr, remErr)
		}
		d.dnsCurrent = false
	}

	err := d.installNFTDNSGuard()
	if err == nil {
		d.dnsGuard, d.dnsCurrent = true, true
		remErr := d.removeIPTablesDNSGuard()
		return errors.Join(iptRecoverErr, remErr)
	}
	primaryErr := errors.Join(nftRecoverErr, fmt.Errorf("install nftables exit DNS guard: %w", err))
	// Fall back to iptables + ip6tables, verifying live kernel state and
	// committing each family as one atomic transaction.
	iptErr := d.installIPTablesDNSGuard()
	if iptErr != nil || iptRecoverErr != nil {
		// Incomplete fallback or unverified iptables cleanup state is a HARD error.
		return errors.Join(primaryErr, iptRecoverErr, iptErr)
	}
	// Both IPv4 and IPv6 fallback chains are verified active and exempt AckTier's SocketMark.
	// Any primary nft probe/install error is a degraded warning, not a startup blocker.
	return &DNSGuardDegradedError{Cause: primaryErr, AllowsUnderlayDNS: true}
}

func (d *linuxTUN) installIPTablesDNSGuard() error {
	var errs error
	for _, fam := range []struct {
		bin   string
		state *iptFamilyState
	}{
		{bin: "iptables", state: &d.dnsGuardV4},
		{bin: "ip6tables", state: &d.dnsGuardV6},
	} {
		if fam.state.ready() && !d.verifyIPTablesDNSGuard(fam.bin) {
			fam.state.hooked = false
			fam.state.rulesComplete = false
		}
		if !fam.state.ready() {
			if err := d.commitIPTablesDNSGuard(fam.bin, fam.state); err != nil {
				errs = errors.Join(errs, err)
				continue
			}
		}
		// A prior release could crash with its staging chain still in use.
		// Retire it only after the canonical replacement is committed.
		if fam.state.stagingExists {
			_, err := d.removeIPTablesChain(fam.bin, exitDNSIPTablesStagingChain)
			fam.state.stagingExists = err != nil
			errs = errors.Join(errs, err)
		}
	}
	return errs
}

func (d *linuxTUN) commitIPTablesDNSGuard(bin string, state *iptFamilyState) error {
	restore := bin + "-restore"
	if _, err := d.dnsLookPath(restore); err != nil {
		return fmt.Errorf("%s unavailable for fallback DNS guard: %w", restore, err)
	}
	chain := exitDNSIPTablesChain
	var hookFirst, hookPresent bool
	if state.chainExists {
		err := d.dnsCmd(bin, "-w", "-L", chain, "-n")
		if err == nil {
			hookFirst, hookPresent, err = d.isIPTablesHookFirst(bin)
		}
		if err != nil && !isIPTablesNotFound(err) {
			return fmt.Errorf("%s inspect DNS guard chain: %w", bin, err)
		}
	}

	// --noflush retains unrelated rules. The declaration replaces only the
	// AckTier chain, and nothing changes in the kernel until COMMIT.
	// If the OUTPUT jump drifted below another rule, delete+re-insert at #1
	// inside the same atomic transaction so there is zero gap and no duplicate.
	var rules strings.Builder
	fmt.Fprintf(&rules, "*filter\n:%s - [0:0]\n", chain)
	if !hookFirst {
		if hookPresent {
			fmt.Fprintf(&rules, "-D OUTPUT -j %s\n", chain)
		}
		fmt.Fprintf(&rules, "-I OUTPUT 1 -j %s\n", chain)
	}
	rules.WriteString(strings.Join(d.iptablesDNSRules(), "\n"))
	rules.WriteByte('\n')
	rules.WriteString("COMMIT\n")

	// A timeout can leave the outcome unknown; keep the chain on the cleanup list.
	state.chainExists = true
	if err := d.restoreIPTables(restore, rules.String()); err != nil {
		return fmt.Errorf("commit %s DNS guard: %w", bin, err)
	}
	state.hooked = true
	state.rulesComplete = true
	return nil
}

func (d *linuxTUN) restoreIPTables(restore, rules string) error {
	if d.dnsRestoreFn != nil {
		return d.dnsRestoreFn(restore, rules)
	}
	_, err := linuxnet.Command(rules, restore, "--wait", "--noflush")
	return err
}

// removeIPTablesChain reports whether OUTPUT is known to no longer jump to
// chain separately from whether the chain itself could be deleted.
func (d *linuxTUN) removeIPTablesChain(bin, chain string) (unhooked bool, err error) {
	for {
		err := d.dnsCmd(bin, "-w", "-D", "OUTPUT", "-j", chain)
		if err == nil {
			continue
		}
		if !isIPTablesNotFound(err) {
			return false, fmt.Errorf("%s unlink %s: %w", bin, chain, err)
		}
		break
	}
	if err := d.dnsCmd(bin, "-w", "-F", chain); err != nil && !isIPTablesNotFound(err) {
		return true, fmt.Errorf("%s flush %s: %w", bin, chain, err)
	}
	if err := d.dnsCmd(bin, "-w", "-X", chain); err != nil && !isIPTablesNotFound(err) {
		return true, fmt.Errorf("%s delete %s: %w", bin, chain, err)
	}
	return true, nil
}

func (d *linuxTUN) removeIPTablesDNSGuard() error {
	var errs error
	for _, fam := range []struct {
		bin   string
		state *iptFamilyState
	}{
		{bin: "iptables", state: &d.dnsGuardV4},
		{bin: "ip6tables", state: &d.dnsGuardV6},
	} {
		if !fam.state.needsCleanup() {
			continue
		}
		if _, err := d.dnsLookPath(fam.bin); err != nil {
			errs = errors.Join(errs, fmt.Errorf("%s unavailable while removing %s: %w", fam.bin, exitDNSIPTablesChain, err))
			continue
		}

		if fam.state.chainExists {
			unhooked, err := d.removeIPTablesChain(fam.bin, exitDNSIPTablesChain)
			if unhooked {
				fam.state.hooked = false
				fam.state.rulesComplete = false
			}
			fam.state.chainExists = err != nil
			errs = errors.Join(errs, err)
		}
		if fam.state.stagingExists {
			_, err := d.removeIPTablesChain(fam.bin, exitDNSIPTablesStagingChain)
			fam.state.stagingExists = err != nil
			errs = errors.Join(errs, err)
		}
	}
	return errs
}
