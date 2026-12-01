//go:build linux

package tun

import (
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"

	"github.com/ackwrap/acktier/internal/daemon/linuxnet"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
)

const exitDNSFirewallTable = "acktier_exit_dns"
const exitDNSFirewallOwner = "AckTier system exit DNS"
const exitDNSIPTablesChain = "ACKTIER_EXIT_DNS"
const exitDNSIPTablesStagingChain = "ACKTIER_EXIT_DNS_NEW"

func (d *linuxTUN) dnsCmd(bin string, args ...string) error {
	if d.dnsCmdFn != nil {
		return d.dnsCmdFn(bin, args...)
	}
	return runRouteCommand(bin, args...)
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
	return linuxnet.OwnedTable("nft", exitDNSFirewallTable, exitDNSFirewallOwner, strconv.Itoa(underlay.SocketMark), "output")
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

func (d *linuxTUN) recoverDNSGuard() error {
	// Claim any surviving owned iptables/ip6tables canonical or staging chains
	// left by a crashed daemon. Leave rulesComplete=false so enable always swaps
	// in a verified fresh chain while disable/nft-recovery always removes them.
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
			if err := d.dnsCmd(fam.bin, "-w", "-L", chain, "-n"); err == nil {
				fam.state.chainExists = true
				if err := d.dnsCmd(fam.bin, "-w", "-C", "OUTPUT", "-j", chain); err == nil {
					fam.state.hooked = true
				}
			}
		}
	}
	d.dnsGuardRecovered = true

	// Ordinary overlay use does not require nftables.
	if _, err := d.dnsLookPath("nft"); err != nil {
		return nil
	}
	var err error
	d.dnsGuard, err = d.ownedDNSGuard()
	if errors.Is(err, linuxnet.ErrForeignTable) {
		return nil
	}
	return err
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
	return err
}

func (d *linuxTUN) syncDNSGuard(active bool) error {
	if !d.dnsGuardRecovered {
		if err := d.recoverDNSGuard(); err != nil && !active {
			return err
		}
	}
	if active && d.dnsCurrent && !d.dnsGuardV4.needsCleanup() && !d.dnsGuardV6.needsCleanup() {
		return nil
	}
	if !active && !d.dnsGuard && !d.dnsGuardV4.needsCleanup() && !d.dnsGuardV6.needsCleanup() {
		return nil
	}
	if !active {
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
		return errors.Join(nftErr, iptErr)
	}

	if d.dnsCurrent {
		return d.removeIPTablesDNSGuard()
	}

	err := d.installNFTDNSGuard()
	if err == nil {
		d.dnsGuard, d.dnsCurrent = true, true
		return d.removeIPTablesDNSGuard()
	}
	nftErr := fmt.Errorf("install nftables exit DNS guard: %w", err)
	// Fall back to iptables + ip6tables OUTPUT chain (per-family 3-state tracked)
	// using atomic staging-chain swap so live chains are never flushed in place.
	iptErr := d.installIPTablesDNSGuard()
	if iptErr != nil {
		// Partial or failed fallback is a HARD error (not degraded-only).
		return errors.Join(nftErr, iptErr)
	}
	// Both IPv4 and IPv6 fallback chains are active and exempt AckTier's SocketMark.
	return &DNSGuardDegradedError{Cause: nftErr, AllowsUnderlayDNS: true}
}

func (d *linuxTUN) installIPTablesDNSGuard() error {
	mark := fmt.Sprintf("%#x/%#x", underlay.SocketMark, underlay.SocketMark)
	var errs error
	for _, fam := range []struct {
		bin   string
		state *iptFamilyState
	}{
		{bin: "iptables", state: &d.dnsGuardV4},
		{bin: "ip6tables", state: &d.dnsGuardV6},
	} {
		if fam.state.ready() {
			continue
		}
		if _, err := d.dnsLookPath(fam.bin); err != nil {
			errs = errors.Join(errs, fmt.Errorf("%s unavailable for fallback DNS guard: %w", fam.bin, err))
			continue
		}
		// Step 1: Prepare an unhooked staging chain so any existing live chain
		// remains intact while the replacement ruleset is populated.
		for {
			err := d.dnsCmd(fam.bin, "-w", "-D", "OUTPUT", "-j", exitDNSIPTablesStagingChain)
			if err == nil {
				continue
			}
			if !isIPTablesNotFound(err) {
				errs = errors.Join(errs, fmt.Errorf("%s unlink staging %s: %w", fam.bin, exitDNSIPTablesStagingChain, err))
			}
			break
		}
		if err := d.dnsCmd(fam.bin, "-w", "-N", exitDNSIPTablesStagingChain); err != nil && !strings.Contains(strings.ToLower(err.Error()), "chain already exists") {
			if checkErr := d.dnsCmd(fam.bin, "-w", "-L", exitDNSIPTablesStagingChain, "-n"); checkErr != nil {
				errs = errors.Join(errs, fmt.Errorf("%s create %s: %w", fam.bin, exitDNSIPTablesStagingChain, err))
				continue
			}
		}
		fam.state.chainExists = true
		if err := d.dnsCmd(fam.bin, "-w", "-F", exitDNSIPTablesStagingChain); err != nil {
			errs = errors.Join(errs, fmt.Errorf("%s flush %s: %w", fam.bin, exitDNSIPTablesStagingChain, err))
			continue
		}

		var familyErr error
		for _, rule := range [][]string{
			{"-w", "-A", exitDNSIPTablesStagingChain, "-o", "lo", "-j", "RETURN"},
			{"-w", "-A", exitDNSIPTablesStagingChain, "-o", d.name, "-j", "RETURN"},
			{"-w", "-A", exitDNSIPTablesStagingChain, "-m", "mark", "--mark", mark, "-j", "RETURN"},
			{"-w", "-A", exitDNSIPTablesStagingChain, "-p", "udp", "--dport", "53", "-j", "REJECT"},
			{"-w", "-A", exitDNSIPTablesStagingChain, "-p", "tcp", "--dport", "53", "-j", "REJECT", "--reject-with", "tcp-reset"},
			{"-w", "-A", exitDNSIPTablesStagingChain, "-p", "udp", "--dport", "853", "-j", "REJECT"},
			{"-w", "-A", exitDNSIPTablesStagingChain, "-p", "tcp", "--dport", "853", "-j", "REJECT", "--reject-with", "tcp-reset"},
		} {
			if err := d.dnsCmd(fam.bin, rule...); err != nil {
				familyErr = errors.Join(familyErr, fmt.Errorf("%s append %s: %w", fam.bin, exitDNSIPTablesStagingChain, err))
				break
			}
		}
		if familyErr != nil {
			fam.state.rulesComplete = false
			errs = errors.Join(errs, familyErr)
			continue
		}

		// Step 2: Hook the complete replacement chain into OUTPUT FIRST.
		if err := d.dnsCmd(fam.bin, "-w", "-I", "OUTPUT", "1", "-j", exitDNSIPTablesStagingChain); err != nil {
			fam.state.rulesComplete = false
			errs = errors.Join(errs, fmt.Errorf("%s jump OUTPUT -> %s: %w", fam.bin, exitDNSIPTablesStagingChain, err))
			continue
		}
		fam.state.hooked = true

		// Step 3: Unlink and delete the previous canonical chain while the staging chain protects OUTPUT.
		for {
			err := d.dnsCmd(fam.bin, "-w", "-D", "OUTPUT", "-j", exitDNSIPTablesChain)
			if err == nil {
				continue
			}
			if !isIPTablesNotFound(err) {
				familyErr = errors.Join(familyErr, fmt.Errorf("%s unlink old %s: %w", fam.bin, exitDNSIPTablesChain, err))
			}
			break
		}
		if err := d.dnsCmd(fam.bin, "-w", "-F", exitDNSIPTablesChain); err != nil && !isIPTablesNotFound(err) {
			familyErr = errors.Join(familyErr, fmt.Errorf("%s flush old %s: %w", fam.bin, exitDNSIPTablesChain, err))
		}
		if err := d.dnsCmd(fam.bin, "-w", "-X", exitDNSIPTablesChain); err != nil && !isIPTablesNotFound(err) {
			familyErr = errors.Join(familyErr, fmt.Errorf("%s delete old %s: %w", fam.bin, exitDNSIPTablesChain, err))
		}
		if familyErr != nil {
			fam.state.rulesComplete = false
			errs = errors.Join(errs, familyErr)
			continue
		}

		// Step 4: Atomically rename the live staging chain to the canonical name.
		if err := d.dnsCmd(fam.bin, "-w", "-E", exitDNSIPTablesStagingChain, exitDNSIPTablesChain); err != nil {
			fam.state.rulesComplete = false
			errs = errors.Join(errs, fmt.Errorf("%s rename %s -> %s: %w", fam.bin, exitDNSIPTablesStagingChain, exitDNSIPTablesChain, err))
			continue
		}
		fam.state.chainExists = true
		fam.state.hooked = true
		fam.state.rulesComplete = true
	}
	return errs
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

		// Step 1: Unlink OUTPUT references FIRST. As soon as OUTPUT no longer jumps
		// to our chains, clear hooked/rulesComplete immediately even if chain deletion fails.
		var unlinkErr error
		for _, chain := range []string{exitDNSIPTablesChain, exitDNSIPTablesStagingChain} {
			for {
				err := d.dnsCmd(fam.bin, "-w", "-D", "OUTPUT", "-j", chain)
				if err == nil {
					continue
				}
				if !isIPTablesNotFound(err) {
					unlinkErr = errors.Join(unlinkErr, fmt.Errorf("%s unlink %s: %w", fam.bin, chain, err))
				}
				break
			}
		}
		if unlinkErr == nil {
			fam.state.hooked = false
			fam.state.rulesComplete = false
		}

		// Step 2: Flush and delete canonical and staging chains; clear chainExists
		// ONLY after both unlink and delete succeed.
		var deleteErr error
		for _, chain := range []string{exitDNSIPTablesChain, exitDNSIPTablesStagingChain} {
			if err := d.dnsCmd(fam.bin, "-w", "-F", chain); err != nil && !isIPTablesNotFound(err) {
				deleteErr = errors.Join(deleteErr, fmt.Errorf("%s flush %s: %w", fam.bin, chain, err))
			}
			if err := d.dnsCmd(fam.bin, "-w", "-X", chain); err != nil && !isIPTablesNotFound(err) {
				deleteErr = errors.Join(deleteErr, fmt.Errorf("%s delete %s: %w", fam.bin, chain, err))
			}
		}
		if unlinkErr == nil && deleteErr == nil {
			fam.state.chainExists = false
		} else {
			errs = errors.Join(errs, unlinkErr, deleteErr)
		}
	}
	return errs
}
