//go:build darwin

package tun

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"time"
)

const darwinStrictPFAnchor = "com.apple/acktier.exit_strict"

func buildDarwinStrictPFRules(utun string, v4, v6 []netip.Prefix, underlayAddrs []netip.Addr) string {
	var b strings.Builder
	b.WriteString("# AckTier strict exit bypass guard\n")
	b.WriteString("pass out quick on lo0 all\n")
	fmt.Fprintf(&b, "pass out quick on %s all\n", utun)
	b.WriteString("pass out quick inet proto udp from any port 68 to any port 67\n")
	b.WriteString("pass out quick inet6 proto udp from any port 546 to any port 547\n")
	b.WriteString("pass out quick inet6 proto ipv6-icmp icmp6-type { routersol, neighbrsol, neighbradv }\n")

	var allowV4, allowV6 []string
	seenV4 := make(map[string]bool)
	seenV6 := make(map[string]bool)
	addV4 := func(s string) {
		if !seenV4[s] {
			seenV4[s] = true
			allowV4 = append(allowV4, s)
		}
	}
	addV6 := func(s string) {
		if !seenV6[s] {
			seenV6[s] = true
			allowV6 = append(allowV6, s)
		}
	}
	for _, p := range v4 {
		addV4(p.String())
	}
	for _, p := range v6 {
		addV6(p.String())
	}
	for _, ip := range underlayAddrs {
		ip = ip.Unmap()
		if !ip.IsValid() || ip.IsLoopback() {
			continue
		}
		if ip.Is4() {
			addV4(ip.String())
		} else {
			addV6(ip.String())
		}
	}
	slices.Sort(allowV4)
	slices.Sort(allowV6)
	if len(allowV4) > 0 {
		fmt.Fprintf(&b, "pass out quick inet to { %s }\n", strings.Join(allowV4, ", "))
	}
	if len(allowV6) > 0 {
		fmt.Fprintf(&b, "pass out quick inet6 to { %s }\n", strings.Join(allowV6, ", "))
	}
	b.WriteString("block drop out quick all\n")
	return b.String()
}

func (d *darwinTUN) syncStrictExitGuard(plan RoutePlan) error {
	active := plan.Exit && plan.BlockDirectBypass
	if !active {
		return d.removeStrictExitGuard()
	}
	v4, v6 := strictExitBypassPrefixes(plan)
	rules := buildDarwinStrictPFRules(d.name, v4, v6, plan.UnderlayPeers)
	if d.strictPFActive && d.strictPFProgram == rules {
		return nil
	}
	if d.pfToken == "" {
		out, err := runPFCommand("", "-E")
		if err != nil {
			return fmt.Errorf("enable macOS pf strict exit guard: %w", err)
		}
		d.pfToken = parsePFToken(out)
	}
	if _, err := runPFCommand(rules, "-a", darwinStrictPFAnchor, "-f", "-"); err != nil {
		return fmt.Errorf("install macOS pf strict exit guard: %w", err)
	}
	d.strictPFActive = true
	d.strictPFProgram = rules
	return nil
}

func (d *darwinTUN) removeStrictExitGuard() error {
	if !d.strictPFActive && d.pfToken == "" {
		// Still flush any stale anchor from a crashed daemon best-effort.
		_, _ = runPFCommand("", "-a", darwinStrictPFAnchor, "-F", "all")
		return nil
	}
	var errs error
	if _, err := runPFCommand("", "-a", darwinStrictPFAnchor, "-F", "all"); err != nil {
		errs = errors.Join(errs, err)
	}
	if d.pfToken != "" {
		if _, err := runPFCommand("", "-X", d.pfToken); err != nil {
			errs = errors.Join(errs, err)
		} else {
			d.pfToken = ""
		}
	}
	if errs == nil {
		d.strictPFActive = false
		d.strictPFProgram = ""
	}
	return errs
}

func parsePFToken(out string) string {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(line, "Token : "); ok {
			return strings.TrimSpace(rest)
		}
	}
	return ""
}

func runPFCommand(stdin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "pfctl", args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		return text, fmt.Errorf("pfctl %s: %w: %s", strings.Join(args, " "), err, text)
	}
	return text, nil
}
