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

func ownedDNSGuard() (bool, error) {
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
	// Claim any surviving owned iptables/ip6tables fallback chains left by a crashed daemon.
	// Mark them dirty (not ready) so disable removes them and enable rebuilds them cleanly.
	for _, fam := range []struct {
		bin   string
		dirty *bool
	}{
		{bin: "iptables", dirty: &d.dnsGuardIPv4Dirty},
		{bin: "ip6tables", dirty: &d.dnsGuardIPv6Dirty},
	} {
		if _, err := d.dnsLookPath(fam.bin); err != nil {
			continue
		}
		if err := d.dnsCmd(fam.bin, "-w", "-L", exitDNSIPTablesChain, "-n"); err == nil {
			*fam.dirty = true
		}
	}
	// Ordinary overlay use does not require nftables.
	if _, err := d.dnsLookPath("nft"); err != nil {
		return nil
	}
	var err error
	d.dnsGuard, err = ownedDNSGuard()
	if errors.Is(err, linuxnet.ErrForeignTable) {
		return nil
	}
	return err
}

func (d *linuxTUN) syncDNSGuard(active bool) error {
	if active && d.dnsCurrent && !d.dnsGuardIPv4 && !d.dnsGuardIPv6 && !d.dnsGuardIPv4Dirty && !d.dnsGuardIPv6Dirty {
		return nil
	}
	if !active && !d.dnsGuard && !d.dnsGuardIPv4 && !d.dnsGuardIPv6 && !d.dnsGuardIPv4Dirty && !d.dnsGuardIPv6Dirty {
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

	// An interface-bound resolver can still send through a physical link.
	// Check actual output packets so LAN bypass and socket routing cannot
	// send DNS there. Allow tunnel traffic, local stubs and AckTier underlay.
	iface, err := net.InterfaceByName(d.name)
	if err != nil {
		return err
	}
	owned, err := ownedDNSGuard()
	if err == nil {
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
		if _, err = linuxnet.Command(rules, "nft", "-f", "-"); err == nil {
			d.dnsGuard, d.dnsCurrent = true, true
			return d.removeIPTablesDNSGuard()
		}
	}
	nftErr := fmt.Errorf("install nftables exit DNS guard: %w", err)
	// Fall back to iptables + ip6tables OUTPUT chain (per-family tracked) so
	// interface-bound DNS/DoT stays blocked while preserving AckTier's marked underlay.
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
		ready *bool
		dirty *bool
	}{
		{bin: "iptables", ready: &d.dnsGuardIPv4, dirty: &d.dnsGuardIPv4Dirty},
		{bin: "ip6tables", ready: &d.dnsGuardIPv6, dirty: &d.dnsGuardIPv6Dirty},
	} {
		if *fam.ready {
			continue
		}
		if _, err := d.dnsLookPath(fam.bin); err != nil {
			errs = errors.Join(errs, fmt.Errorf("%s unavailable for fallback DNS guard: %w", fam.bin, err))
			continue
		}
		// Ensure chain exists; mark dirty immediately so partial installs are always cleaned up.
		if err := d.dnsCmd(fam.bin, "-w", "-N", exitDNSIPTablesChain); err != nil && !strings.Contains(strings.ToLower(err.Error()), "chain already exists") {
			// Verify whether chain already exists before failing.
			if checkErr := d.dnsCmd(fam.bin, "-w", "-L", exitDNSIPTablesChain, "-n"); checkErr != nil {
				errs = errors.Join(errs, fmt.Errorf("%s create %s: %w", fam.bin, exitDNSIPTablesChain, err))
				continue
			}
		}
		*fam.dirty = true
		if err := d.dnsCmd(fam.bin, "-w", "-F", exitDNSIPTablesChain); err != nil {
			errs = errors.Join(errs, fmt.Errorf("%s flush %s: %w", fam.bin, exitDNSIPTablesChain, err))
			continue
		}
		var familyErr error
		for _, rule := range [][]string{
			{"-w", "-A", exitDNSIPTablesChain, "-o", "lo", "-j", "RETURN"},
			{"-w", "-A", exitDNSIPTablesChain, "-o", d.name, "-j", "RETURN"},
			{"-w", "-A", exitDNSIPTablesChain, "-m", "mark", "--mark", mark, "-j", "RETURN"},
			{"-w", "-A", exitDNSIPTablesChain, "-p", "udp", "--dport", "53", "-j", "REJECT"},
			{"-w", "-A", exitDNSIPTablesChain, "-p", "tcp", "--dport", "53", "-j", "REJECT", "--reject-with", "tcp-reset"},
			{"-w", "-A", exitDNSIPTablesChain, "-p", "udp", "--dport", "853", "-j", "REJECT"},
			{"-w", "-A", exitDNSIPTablesChain, "-p", "tcp", "--dport", "853", "-j", "REJECT", "--reject-with", "tcp-reset"},
		} {
			if err := d.dnsCmd(fam.bin, rule...); err != nil {
				familyErr = errors.Join(familyErr, fmt.Errorf("%s append %s: %w", fam.bin, exitDNSIPTablesChain, err))
			}
		}
		if err := d.dnsCmd(fam.bin, "-w", "-C", "OUTPUT", "-j", exitDNSIPTablesChain); err != nil {
			if err := d.dnsCmd(fam.bin, "-w", "-I", "OUTPUT", "1", "-j", exitDNSIPTablesChain); err != nil {
				familyErr = errors.Join(familyErr, fmt.Errorf("%s jump OUTPUT -> %s: %w", fam.bin, exitDNSIPTablesChain, err))
			}
		}
		if familyErr != nil {
			errs = errors.Join(errs, familyErr)
		} else {
			*fam.ready = true
		}
	}
	return errs
}

func (d *linuxTUN) removeIPTablesDNSGuard() error {
	var errs error
	for _, fam := range []struct {
		bin   string
		ready *bool
		dirty *bool
	}{
		{bin: "iptables", ready: &d.dnsGuardIPv4, dirty: &d.dnsGuardIPv4Dirty},
		{bin: "ip6tables", ready: &d.dnsGuardIPv6, dirty: &d.dnsGuardIPv6Dirty},
	} {
		if !*fam.ready && !*fam.dirty {
			continue
		}
		if _, err := d.dnsLookPath(fam.bin); err != nil {
			errs = errors.Join(errs, fmt.Errorf("%s unavailable while removing %s: %w", fam.bin, exitDNSIPTablesChain, err))
			continue
		}
		var familyErr error
		for {
			err := d.dnsCmd(fam.bin, "-w", "-D", "OUTPUT", "-j", exitDNSIPTablesChain)
			if err == nil {
				continue
			}
			if !isIPTablesNotFound(err) {
				familyErr = errors.Join(familyErr, fmt.Errorf("%s unlink %s: %w", fam.bin, exitDNSIPTablesChain, err))
			}
			break
		}
		if err := d.dnsCmd(fam.bin, "-w", "-F", exitDNSIPTablesChain); err != nil && !isIPTablesNotFound(err) {
			familyErr = errors.Join(familyErr, fmt.Errorf("%s flush %s: %w", fam.bin, exitDNSIPTablesChain, err))
		}
		if err := d.dnsCmd(fam.bin, "-w", "-X", exitDNSIPTablesChain); err != nil && !isIPTablesNotFound(err) {
			familyErr = errors.Join(familyErr, fmt.Errorf("%s delete %s: %w", fam.bin, exitDNSIPTablesChain, err))
		}
		if familyErr == nil {
			// Clear state ONLY after deletion is confirmed.
			*fam.ready = false
			*fam.dirty = false
		} else {
			errs = errors.Join(errs, familyErr)
		}
	}
	return errs
}
