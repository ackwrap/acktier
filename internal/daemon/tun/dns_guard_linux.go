package tun

import (
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strconv"

	"github.com/ackwrap/acktier/internal/daemon/linuxnet"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
)

const exitDNSFirewallTable = "acktier_exit_dns"
const exitDNSFirewallOwner = "AckTier system exit DNS"
const exitDNSIPTablesChain = "ACKTIER_EXIT_DNS"

func ownedDNSGuard() (bool, error) {
	return linuxnet.OwnedTable("nft", exitDNSFirewallTable, exitDNSFirewallOwner, strconv.Itoa(underlay.SocketMark), "output")
}

func (d *linuxTUN) recoverDNSGuard() error {
	// Clean any stale iptables/ip6tables fallback chain left by a crashed daemon.
	_ = d.removeIPTablesDNSGuard()
	// Ordinary overlay use does not require nftables.
	if _, err := exec.LookPath("nft"); err != nil {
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
	if active && d.dnsCurrent || !active && !d.dnsGuard && !d.dnsGuardIPTables {
		return nil
	}
	if !active {
		var nftErr, iptErr error
		if d.dnsGuard {
			err := runRouteCommand("nft", "delete", "table", "inet", exitDNSFirewallTable)
			if err != nil && !missingLinuxRoute(err) {
				nftErr = err
			} else {
				d.dnsGuard, d.dnsCurrent = false, false
			}
		}
		if d.dnsGuardIPTables {
			iptErr = d.removeIPTablesDNSGuard()
			if iptErr == nil {
				d.dnsGuardIPTables = false
			}
		}
		return errors.Join(nftErr, iptErr)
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
			if d.dnsGuardIPTables {
				if remErr := d.removeIPTablesDNSGuard(); remErr == nil {
					d.dnsGuardIPTables = false
				}
			}
			return nil
		}
	}
	nftErr := fmt.Errorf("install nftables exit DNS guard: %w", err)
	// Fall back to iptables + ip6tables OUTPUT chain so interface-bound DNS/DoT
	// (including systemd-resolved link-scoped queries) stays blocked even when nft fails.
	if !d.dnsGuardIPTables {
		if iptErr := d.installIPTablesDNSGuard(); iptErr != nil {
			return errors.Join(nftErr, iptErr)
		}
		d.dnsGuardIPTables = true
	}
	return nftErr
}

func (d *linuxTUN) installIPTablesDNSGuard() error {
	mark := fmt.Sprintf("%#x/%#x", underlay.SocketMark, underlay.SocketMark)
	var errs error
	for _, bin := range []string{"iptables", "ip6tables"} {
		if _, err := exec.LookPath(bin); err != nil {
			errs = errors.Join(errs, fmt.Errorf("%s unavailable for fallback DNS guard: %w", bin, err))
			continue
		}
		_ = runRouteCommand(bin, "-w", "-N", exitDNSIPTablesChain)
		if err := runRouteCommand(bin, "-w", "-F", exitDNSIPTablesChain); err != nil {
			errs = errors.Join(errs, fmt.Errorf("%s flush %s: %w", bin, exitDNSIPTablesChain, err))
			continue
		}
		for _, rule := range [][]string{
			{"-w", "-A", exitDNSIPTablesChain, "-o", "lo", "-j", "RETURN"},
			{"-w", "-A", exitDNSIPTablesChain, "-o", d.name, "-j", "RETURN"},
			{"-w", "-A", exitDNSIPTablesChain, "-m", "mark", "--mark", mark, "-j", "RETURN"},
			{"-w", "-A", exitDNSIPTablesChain, "-p", "udp", "--dport", "53", "-j", "REJECT"},
			{"-w", "-A", exitDNSIPTablesChain, "-p", "tcp", "--dport", "53", "-j", "REJECT", "--reject-with", "tcp-reset"},
			{"-w", "-A", exitDNSIPTablesChain, "-p", "udp", "--dport", "853", "-j", "REJECT"},
			{"-w", "-A", exitDNSIPTablesChain, "-p", "tcp", "--dport", "853", "-j", "REJECT", "--reject-with", "tcp-reset"},
		} {
			if err := runRouteCommand(bin, rule...); err != nil {
				errs = errors.Join(errs, fmt.Errorf("%s append %s: %w", bin, exitDNSIPTablesChain, err))
			}
		}
		if err := runRouteCommand(bin, "-w", "-C", "OUTPUT", "-j", exitDNSIPTablesChain); err != nil {
			if err := runRouteCommand(bin, "-w", "-I", "OUTPUT", "1", "-j", exitDNSIPTablesChain); err != nil {
				errs = errors.Join(errs, fmt.Errorf("%s jump OUTPUT -> %s: %w", bin, exitDNSIPTablesChain, err))
			}
		}
	}
	return errs
}

func (d *linuxTUN) removeIPTablesDNSGuard() error {
	var errs error
	for _, bin := range []string{"iptables", "ip6tables"} {
		if _, err := exec.LookPath(bin); err != nil {
			continue
		}
		for runRouteCommand(bin, "-w", "-D", "OUTPUT", "-j", exitDNSIPTablesChain) == nil {
		}
		_ = runRouteCommand(bin, "-w", "-F", exitDNSIPTablesChain)
		_ = runRouteCommand(bin, "-w", "-X", exitDNSIPTablesChain)
	}
	return errs
}
