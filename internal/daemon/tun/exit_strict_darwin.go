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

func buildDarwinL2OnlyPFRules(utun string) string {
	var b strings.Builder
	b.WriteString("# AckTier L2 outbound leak guard\n")
	b.WriteString("pass out quick on lo0 all\n")
	fmt.Fprintf(&b, "pass out quick on %s all\n", utun)
	b.WriteString("pass out quick inet proto udp from any port 68 to any port 67\n")
	b.WriteString("pass out quick inet6 proto udp from any port 546 to any port 547\n")
	b.WriteString("pass out quick inet6 proto ipv6-icmp icmp6-type { routersol, neighbrsol, neighbradv }\n")
	fmt.Fprintf(&b, "block drop out quick inet to { %s }\n", joinPrefixes(strictBaseV4))
	fmt.Fprintf(&b, "block drop out quick inet6 to { %s }\n", joinPrefixes(strictBaseV6))
	return b.String()
}

func (d *darwinTUN) syncStrictExitGuard(plan RoutePlan) error {
	if plan.PreserveKillSwitch {
		return nil
	}
	strict := plan.BlockDirectBypass || plan.ExitNoFallback
	active := plan.Exit && (strict || plan.BlockL2Outbound)
	if !active {
		return d.removeStrictExitGuard()
	}
	var rules string
	if strict {
		v4, v6 := strictExitBypassPrefixes(plan)
		rules = buildDarwinStrictPFRules(d.name, v4, v6, plan.UnderlayPeers)
	} else {
		rules = buildDarwinL2OnlyPFRules(d.name)
	}
	root, err := runPFCommand("", "-sr")
	if err != nil {
		return fmt.Errorf("inspect macOS pf root rules: %w", err)
	}
	if !strictPFAnchorReferenced(root) {
		return fmt.Errorf("macOS pf root rules do not call %s", darwinStrictPFAnchor)
	}
	if d.pfToken != "" {
		info, err := runPFCommand("", "-s", "info")
		if err != nil {
			return fmt.Errorf("inspect macOS pf status: %w", err)
		}
		enabled := false
		for line := range strings.Lines(info) {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[0] == "Status:" {
				switch fields[1] {
				case "Enabled":
					enabled = true
				case "Disabled":
					// A forced PF stop invalidates the previous enable reference.
					d.pfToken = ""
				}
				break
			}
		}
		if !enabled && d.pfToken != "" {
			return errors.New("could not determine macOS pf status")
		}
		if enabled && d.strictPFActive && d.strictPFProgram == rules {
			live, err := runPFCommand("", "-a", darwinStrictPFAnchor, "-sr")
			if err != nil {
				return fmt.Errorf("inspect macOS strict exit anchor: %w", err)
			}
			if live == d.strictPFLive && live != "" {
				return nil
			}
		}
	}
	if d.pfToken == "" {
		out, err := runPFCommand("", "-E")
		if err != nil {
			return fmt.Errorf("enable macOS pf strict exit guard: %w", err)
		}
		d.pfToken = parsePFToken(out)
		if d.pfToken == "" {
			return errors.New("macOS pf did not return an enable reference")
		}
	}
	// Keep lists as rules instead of optimizer-generated tables whose contents
	// would not appear in the anchor's -sr listing.
	if _, err := runPFCommand(rules, "-a", darwinStrictPFAnchor, "-o", "none", "-f", "-"); err != nil {
		return fmt.Errorf("install macOS pf strict exit guard: %w", err)
	}
	d.strictPFActive = true
	d.strictPFProgram = ""
	live, err := runPFCommand("", "-a", darwinStrictPFAnchor, "-sr")
	if err != nil {
		return fmt.Errorf("verify macOS strict exit anchor: %w", err)
	}
	if strict && !strings.Contains(live, "block drop out quick all") {
		return errors.New("macOS strict exit anchor has no default block rule")
	}
	if !strict && !strings.Contains(live, "block drop out quick") {
		return errors.New("macOS L2 exit anchor has no block rule")
	}
	d.strictPFLive = live
	d.strictPFProgram = rules
	return nil
}

func strictPFAnchorReferenced(rules string) bool {
	for line := range strings.Lines(rules) {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "anchor" &&
			(fields[1] == `"com.apple/*"` || fields[1] == `"`+darwinStrictPFAnchor+`"`) {
			tail := strings.Join(fields[2:], " ")
			if tail == "" || tail == "all" || tail == "out all" {
				return true
			}
		}
	}
	return false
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
		d.strictPFProgram, d.strictPFLive = "", ""
	}
	return errs
}

func parsePFToken(out string) string {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		label, rest, ok := strings.Cut(line, ":")
		if ok && strings.TrimSpace(label) == "Token" {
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
