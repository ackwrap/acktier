//go:build linux

package tun

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/ackwrap/acktier/internal/daemon/underlay"
)

func strictHostIPv6Unavailable() bool {
	if ipv6StackUnavailable() {
		return true
	}
	if !linuxInterfaceIPv6Disabled("default") {
		return false
	}
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) == 0 {
		return false
	}
	for _, iface := range ifaces {
		if !linuxInterfaceIPv6Disabled(iface.Name) {
			return false
		}
	}
	return true
}

func strictIPTablesRules(tun string, prefixes []netip.Prefix, ipv6, strict bool) string {
	const add = "-A " + exitStrictIPTablesChain + " "
	var b strings.Builder
	fmt.Fprintf(&b, "%s-o lo -j RETURN\n%s-o %s -j RETURN\n", add, add, quoteIPTablesInterface(tun))
	fmt.Fprintf(&b, "%s-m mark --mark %#x/%#x -j RETURN\n", add, underlay.SocketMark, underlay.SocketMark)
	if ipv6 {
		fmt.Fprintf(&b, "%s-p udp -m udp --sport 546 --dport 547 -j RETURN\n", add)
		for _, kind := range []int{133, 135, 136} {
			fmt.Fprintf(&b, "%s-p ipv6-icmp -m icmp6 --icmpv6-type %d -j RETURN\n", add, kind)
		}
	} else {
		fmt.Fprintf(&b, "%s-p udp -m udp --sport 68 --dport 67 -j RETURN\n", add)
	}
	if !strict {
		blocked := strictBaseV4
		if ipv6 {
			blocked = strictBaseV6
		}
		for _, p := range blocked {
			fmt.Fprintf(&b, "%s-d %s -j DROP\n", add, p)
		}
		b.WriteString(add + "-j RETURN\n")
		return b.String()
	}
	for _, p := range prefixes {
		fmt.Fprintf(&b, "%s-d %s -j RETURN\n", add, p)
	}
	b.WriteString(add + "-j DROP\n")
	return b.String()
}

// Keep the DNS guard first when it is installed. No other host rule may
// precede the strict jump, and duplicate jumps from old installs are removed.
func strictHookPosition(output string) (want, current, count int) {
	want = 1
	lineNo := 0
	for line := range strings.Lines(output) {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "-A OUTPUT ") {
			continue
		}
		lineNo++
		switch line {
		case "-A OUTPUT -j " + exitDNSIPTablesChain:
			if lineNo == 1 {
				want = 2
			}
		case "-A OUTPUT -j " + exitStrictIPTablesChain:
			count++
			current = lineNo
		}
	}
	return
}

func (d *linuxTUN) strictChainMatches(bin, rules string) (bool, error) {
	out, err := d.dnsOutput(bin, "-w", "-S", exitStrictIPTablesChain)
	if isIPTablesNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	out = strings.TrimPrefix(out, "-N "+exitStrictIPTablesChain+"\n")
	out = strings.Replace(out, " -o "+d.name+" -j RETURN", " -o "+quoteIPTablesInterface(d.name)+" -j RETURN", 1)
	return strings.TrimSpace(out) == strings.TrimSpace(rules), nil
}

func (d *linuxTUN) commitStrictFamily(bin string, prefixes []netip.Prefix, ipv6, strict bool, state *iptFamilyState) error {
	if strings.ContainsAny(d.name, "\r\n") {
		return errors.New("invalid interface name in strict firewall rules")
	}
	output, err := d.dnsOutput(bin, "-w", "-S", "OUTPUT")
	if err != nil {
		return err
	}
	want, current, count := strictHookPosition(output)
	rules := strictIPTablesRules(d.name, prefixes, ipv6, strict)
	correctHook := current == want && count == 1
	if correctHook {
		match, err := d.strictChainMatches(bin, rules)
		if err != nil {
			return err
		}
		if match {
			state.chainExists, state.hooked, state.rulesComplete = true, true, true
			return nil
		}
	}
	var tx strings.Builder
	fmt.Fprintf(&tx, "*filter\n:%s - [0:0]\n", exitStrictIPTablesChain)
	if !correctHook {
		for range count {
			fmt.Fprintf(&tx, "-D OUTPUT -j %s\n", exitStrictIPTablesChain)
		}
		fmt.Fprintf(&tx, "-I OUTPUT %d -j %s\n", want, exitStrictIPTablesChain)
	}
	tx.WriteString(rules)
	tx.WriteString("COMMIT\n")
	state.chainExists = true // A timeout leaves the commit outcome unknown.
	if err := d.restoreIPTables(bin+"-restore", tx.String()); err != nil {
		return err
	}
	state.hooked, state.rulesComplete = true, true
	return nil
}
