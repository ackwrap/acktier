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

func ownedDNSGuard() (bool, error) {
	return linuxnet.OwnedTable("nft", exitDNSFirewallTable, exitDNSFirewallOwner, strconv.Itoa(underlay.SocketMark), "output")
}

func (d *linuxTUN) recoverDNSGuard() error {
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
	if active && d.dnsCurrent || !active && !d.dnsGuard {
		return nil
	}
	if !active {
		err := runRouteCommand("nft", "delete", "table", "inet", exitDNSFirewallTable)
		if err != nil && !missingLinuxRoute(err) {
			return err
		}
		d.dnsGuard, d.dnsCurrent = false, false
		return nil
	}

	// An interface-bound resolver can still send through a physical link.
	// Check actual output packets so LAN bypass and socket routing cannot
	// send DNS there. Allow tunnel traffic, local stubs and AckTier underlay.
	iface, err := net.InterfaceByName(d.name)
	if err != nil {
		return err
	}
	owned, err := ownedDNSGuard()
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
	if _, err := linuxnet.Command(rules, "nft", "-f", "-"); err != nil {
		return fmt.Errorf("install nftables exit DNS guard: %w", err)
	}
	d.dnsGuard, d.dnsCurrent = true, true
	return nil
}
