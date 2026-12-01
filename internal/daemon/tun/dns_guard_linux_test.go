//go:build linux

package tun

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

type fakeIPTablesState struct {
	chains         map[string][]string // "iptables:CHAIN" -> rules
	outputJumps    map[string][]string // "iptables" -> targets
	outputPreamble map[string][]string // foreign OUTPUT rules prepended ahead of outputJumps
	failDeleteX    bool
	restoreErr     error
	commits        int
}

func newFakeIPTablesState() *fakeIPTablesState {
	return &fakeIPTablesState{
		chains:         make(map[string][]string),
		outputJumps:    make(map[string][]string),
		outputPreamble: make(map[string][]string),
	}
}

func (f *fakeIPTablesState) exec(bin string, args ...string) error {
	if len(args) < 2 || args[0] != "-w" {
		return errors.New("unexpected args")
	}
	op := args[1]
	switch op {
	case "-L":
		key := bin + ":" + args[2]
		if _, exists := f.chains[key]; !exists {
			return errors.New("iptables: No chain/target/match by that name.")
		}
		return nil
	case "-F":
		key := bin + ":" + args[2]
		if _, exists := f.chains[key]; !exists {
			return errors.New("iptables: No chain/target/match by that name.")
		}
		// Ensure we NEVER flush a chain that is currently hooked into OUTPUT!
		if slices.Contains(f.outputJumps[bin], args[2]) {
			return errors.New("BUG: flushed live hooked chain " + args[2])
		}
		f.chains[key] = nil
		return nil
	case "-C":
		// -w -C OUTPUT -j CHAIN
		target := args[4]
		if slices.Contains(f.outputJumps[bin], target) {
			return nil
		}
		return errors.New("iptables: Bad rule (does a matching rule exist in that chain?).")
	case "-D":
		// -w -D OUTPUT -j CHAIN
		target := args[4]
		idx := slices.Index(f.outputJumps[bin], target)
		if idx < 0 {
			return errors.New("iptables: No chain/target/match by that name.")
		}
		f.outputJumps[bin] = append(f.outputJumps[bin][:idx], f.outputJumps[bin][idx+1:]...)
		return nil
	case "-X":
		key := bin + ":" + args[2]
		if _, exists := f.chains[key]; !exists {
			return errors.New("iptables: No chain/target/match by that name.")
		}
		if f.failDeleteX {
			return errors.New("xtables lock timeout")
		}
		delete(f.chains, key)
		return nil
	}
	return errors.New("unexpected iptables operation: " + strings.Join(args, " "))
}

func (f *fakeIPTablesState) output(bin string, args ...string) (string, error) {
	if len(args) >= 3 && args[0] == "-w" && args[1] == "-S" {
		if args[2] == "OUTPUT" {
			lines := []string{"-P OUTPUT ACCEPT"}
			lines = append(lines, f.outputPreamble[bin]...)
			for _, target := range f.outputJumps[bin] {
				lines = append(lines, "-A OUTPUT -j "+target)
			}
			return strings.Join(lines, "\n"), nil
		}
		key := bin + ":" + args[2]
		rules, exists := f.chains[key]
		if !exists {
			return "", errors.New("iptables: No chain/target/match by that name.")
		}
		return strings.Join(rules, "\n"), nil
	}
	return "", errors.New("unexpected iptables output operation: " + strings.Join(args, " "))
}

func (f *fakeIPTablesState) restore(bin, input string) error {
	if f.restoreErr != nil {
		return f.restoreErr
	}
	table, ok := strings.CutPrefix(input, "*filter\n:"+exitDNSIPTablesChain+" - [0:0]\n")
	if !ok || !strings.HasSuffix(table, "\nCOMMIT\n") {
		return errors.New("invalid DNS guard transaction")
	}
	bin = strings.TrimSuffix(bin, "-restore")
	delJump := "-D OUTPUT -j " + exitDNSIPTablesChain + "\n"
	if strings.HasPrefix(table, delJump) {
		if idx := slices.Index(f.outputJumps[bin], exitDNSIPTablesChain); idx >= 0 {
			f.outputJumps[bin] = append(f.outputJumps[bin][:idx], f.outputJumps[bin][idx+1:]...)
		}
		table = strings.TrimPrefix(table, delJump)
	}
	jump := "-I OUTPUT 1 -j " + exitDNSIPTablesChain + "\n"
	if strings.HasPrefix(table, jump) {
		// Inserting at position 1 moves ahead of any prepended foreign OUTPUT rules.
		f.outputPreamble[bin] = nil
		f.outputJumps[bin] = append([]string{exitDNSIPTablesChain}, f.outputJumps[bin]...)
		table = strings.TrimPrefix(table, jump)
	}
	f.chains[bin+":"+exitDNSIPTablesChain] = strings.Split(strings.TrimSuffix(table, "\nCOMMIT\n"), "\n")
	f.commits++
	return nil
}

func TestLinuxDNSGuardRejectsPartialAndReorderedRules(t *testing.T) {
	const udpReject = `{"rule":{"chain":"output","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":{"set":[53,853]}}},{"reject":null}]}}`
	table := `{"nftables":[{"table":{"family":"inet","name":"` + exitDNSFirewallTable + `","comment":"` + exitDNSFirewallOwner + `"}},` +
		strings.Repeat(`{"rule":{"chain":"output","expr":[{"return":null}]}},`, 4) + udpReject + `]}`
	nftDump := table
	ipt := newFakeIPTablesState()
	dev := &linuxTUN{
		name: "acktier0",
		dnsOutputFn: func(bin string, args ...string) (string, error) {
			if bin == "nft" {
				return nftDump, nil
			}
			return ipt.output(bin, args...)
		},
	}
	digest, err := dev.readNFTDNSGuard()
	if err != nil {
		t.Fatal(err)
	}
	dev.dnsGuardDigest = digest
	if !dev.verifyNFTDNSGuard() {
		t.Fatal("unchanged nft guard rejected")
	}
	nftDump = strings.Replace(table, "[53,853]", "[53]", 1)
	if dev.verifyNFTDNSGuard() {
		t.Fatal("partial nft DNS port coverage accepted")
	}

	const bin = "ip6tables"
	key := bin + ":" + exitDNSIPTablesChain
	ipt.outputJumps[bin] = []string{exitDNSIPTablesChain}
	ipt.chains[key] = dev.iptablesDNSRules()
	ipt.chains[key][3] = strings.Replace(ipt.chains[key][3], " -p udp ", " -p udp -m udp ", 1) + " --reject-with icmp6-port-unreachable"
	if !dev.verifyIPTablesDNSGuard(bin) {
		t.Fatal("canonical ip6tables guard rejected")
	}
	ipt.chains[key][0], ipt.chains[key][3] = ipt.chains[key][3], ipt.chains[key][0]
	if dev.verifyIPTablesDNSGuard(bin) {
		t.Fatal("out-of-order ip6tables guard accepted")
	}
}

func TestLinuxIPTablesUnlinkSuccessDeleteFailureThenReenable(t *testing.T) {
	st := newFakeIPTablesState()
	dev := &linuxTUN{
		name: "acktier0",
		dnsLookPathFn: func(bin string) (string, error) {
			return "/usr/sbin/" + bin, nil
		},
		dnsCmdFn:     st.exec,
		dnsOutputFn:  st.output,
		dnsRestoreFn: st.restore,
		nftOwnedFn: func() (bool, error) {
			return false, nil
		},
		nftInstallFn: func() error {
			return errors.New("nft unavailable")
		},
	}

	// 1. Initial fallback install succeeds on both families -> degraded-only with AllowsUnderlayDNS=true.
	err := dev.syncDNSGuard(true)
	if degraded, allows := IsDegradedDNSGuardOnly(err); !degraded || !allows {
		t.Fatalf("expected degraded-only with underlay DNS allowed, got (%v, %v) err=%v", degraded, allows, err)
	}
	if !dev.dnsGuardV4.ready() || !dev.dnsGuardV6.ready() {
		t.Fatalf("expected v4 & v6 ready, got v4=%+v v6=%+v", dev.dnsGuardV4, dev.dnsGuardV6)
	}

	// 2. Disable: OUTPUT unlink succeeds, but chain delete (-X) fails!
	st.failDeleteX = true
	if err := dev.syncDNSGuard(false); err == nil {
		t.Fatal("expected delete failure error to propagate")
	}
	// Ready/hooked/rulesComplete MUST be cleared immediately after unlink, while chainExists remains true.
	if dev.dnsGuardV4.hooked || dev.dnsGuardV4.rulesComplete || !dev.dnsGuardV4.chainExists {
		t.Fatalf("unexpected v4 state after unlink+delete-fail: %+v", dev.dnsGuardV4)
	}
	if dev.dnsGuardV6.hooked || dev.dnsGuardV6.rulesComplete || !dev.dnsGuardV6.chainExists {
		t.Fatalf("unexpected v6 state after unlink+delete-fail: %+v", dev.dnsGuardV6)
	}

	// 3. Re-enable commits a new ruleset and re-hooks OUTPUT.
	st.failDeleteX = false
	err = dev.syncDNSGuard(true)
	if degraded, allows := IsDegradedDNSGuardOnly(err); !degraded || !allows {
		t.Fatalf("expected re-enable to commit the replacement, got (%v, %v) err=%v", degraded, allows, err)
	}
	if !dev.dnsGuardV4.ready() || !dev.dnsGuardV6.ready() {
		t.Fatalf("expected v4 & v6 ready after re-enable, got v4=%+v v6=%+v", dev.dnsGuardV4, dev.dnsGuardV6)
	}
	for _, bin := range []string{"iptables", "ip6tables"} {
		if !slices.Contains(st.outputJumps[bin], exitDNSIPTablesChain) {
			t.Fatalf("%s OUTPUT must jump to %s after re-enable, got %v", bin, exitDNSIPTablesChain, st.outputJumps[bin])
		}
		if len(st.chains[bin+":"+exitDNSIPTablesChain]) != 7 {
			t.Fatalf("%s %s expected 7 rules, got %d", bin, exitDNSIPTablesChain, len(st.chains[bin+":"+exitDNSIPTablesChain]))
		}
	}
}

func TestLinuxRestartWithStaleFallbackChainAndNFTRecoveryCleanup(t *testing.T) {
	st := newFakeIPTablesState()
	// Simulate surviving fallback chains left by a crashed daemon on both families.
	for _, bin := range []string{"iptables", "ip6tables"} {
		st.chains[bin+":"+exitDNSIPTablesChain] = []string{"stale-rule"}
		st.outputJumps[bin] = []string{exitDNSIPTablesChain}
	}

	nftDeleted := false
	dev := &linuxTUN{
		name: "acktier0",
		dnsLookPathFn: func(bin string) (string, error) {
			return "/usr/sbin/" + bin, nil
		},
		dnsCmdFn: func(bin string, args ...string) error {
			if bin == "nft" && len(args) >= 2 && args[0] == "delete" {
				nftDeleted = true
				return nil
			}
			return st.exec(bin, args...)
		},
		nftOwnedFn: func() (bool, error) {
			return false, nil
		},
		nftInstallFn: func() error {
			return nil // nft has recovered on restart!
		},
	}

	// Simulate restart with saved exit node: syncDNSGuard(true) runs directly BEFORE any disable!
	// It MUST claim the surviving iptables/ip6tables chains and remove them once nft succeeds.
	if err := dev.syncDNSGuard(true); err != nil {
		t.Fatalf("syncDNSGuard(true) with nft recovery failed: %v", err)
	}
	if !dev.dnsCurrent || dev.dnsGuardV4.needsCleanup() || dev.dnsGuardV6.needsCleanup() {
		t.Fatalf("expected nft active and stale iptables chains cleaned, current=%v v4=%+v v6=%+v",
			dev.dnsCurrent, dev.dnsGuardV4, dev.dnsGuardV6)
	}
	for _, bin := range []string{"iptables", "ip6tables"} {
		if len(st.outputJumps[bin]) != 0 || len(st.chains[bin+":"+exitDNSIPTablesChain]) != 0 {
			t.Fatalf("stale %s chain survived nft recovery: jumps=%v chains=%v", bin, st.outputJumps[bin], st.chains)
		}
	}

	// Closing exit deletes the nft table cleanly.
	if err := dev.syncDNSGuard(false); err != nil {
		t.Fatalf("syncDNSGuard(false) failed: %v", err)
	}
	if !nftDeleted || dev.dnsGuard || dev.dnsCurrent {
		t.Fatalf("expected nft table deleted on exit disable, deleted=%v guard=%v current=%v", nftDeleted, dev.dnsGuard, dev.dnsCurrent)
	}

	// A surviving canonical hook must be reused, not duplicated or flushed in place.
	st2 := newFakeIPTablesState()
	for _, bin := range []string{"iptables", "ip6tables"} {
		st2.chains[bin+":"+exitDNSIPTablesChain] = []string{"old-live-rule"}
		st2.outputJumps[bin] = []string{exitDNSIPTablesChain}
	}
	devSwap := &linuxTUN{
		name: "acktier0",
		dnsLookPathFn: func(bin string) (string, error) {
			return "/usr/sbin/" + bin, nil
		},
		dnsCmdFn:     st2.exec,
		dnsOutputFn:  st2.output,
		dnsRestoreFn: st2.restore,
		nftOwnedFn:   func() (bool, error) { return false, nil },
		nftInstallFn: func() error { return errors.New("nft still unavailable") },
	}
	err := devSwap.syncDNSGuard(true)
	if degraded, allows := IsDegradedDNSGuardOnly(err); !degraded || !allows {
		t.Fatalf("expected atomic live-chain swap to succeed as degraded, got (%v, %v) err=%v", degraded, allows, err)
	}
	if !devSwap.dnsGuardV4.ready() || !devSwap.dnsGuardV6.ready() {
		t.Fatalf("expected v4 & v6 ready after atomic live swap, got v4=%+v v6=%+v", devSwap.dnsGuardV4, devSwap.dnsGuardV6)
	}
	for _, bin := range []string{"iptables", "ip6tables"} {
		if !slices.Equal(st2.outputJumps[bin], []string{exitDNSIPTablesChain}) {
			t.Fatalf("%s canonical OUTPUT hook was replaced or duplicated: %v", bin, st2.outputJumps[bin])
		}
	}
}

func TestLinuxIPTablesFallbackPreservesProtectionAcrossFailedCommitAndCleanup(t *testing.T) {
	st := newFakeIPTablesState()
	for _, bin := range []string{"iptables", "ip6tables"} {
		st.chains[bin+":"+exitDNSIPTablesStagingChain] = []string{"previous guard"}
		st.outputJumps[bin] = []string{exitDNSIPTablesStagingChain}
	}
	dev := &linuxTUN{
		name: "acktier0",
		dnsLookPathFn: func(bin string) (string, error) {
			return "/usr/sbin/" + bin, nil
		},
		dnsCmdFn:     st.exec,
		dnsOutputFn:  st.output,
		dnsRestoreFn: st.restore,
		nftOwnedFn:   func() (bool, error) { return false, nil },
		nftInstallFn: func() error { return errors.New("nft unavailable") },
	}

	st.restoreErr = errors.New("transaction rejected")
	if err := dev.syncDNSGuard(true); !errors.Is(err, st.restoreErr) {
		t.Fatalf("expected transaction error, got %v", err)
	}
	for _, bin := range []string{"iptables", "ip6tables"} {
		if !slices.Equal(st.outputJumps[bin], []string{exitDNSIPTablesStagingChain}) {
			t.Fatalf("%s lost its staging guard after the failed commit: %v", bin, st.outputJumps[bin])
		}
	}

	st.restoreErr = nil
	st.failDeleteX = true
	if err := dev.syncDNSGuard(true); err == nil {
		t.Fatal("expected obsolete chain deletion to fail")
	}
	if !dev.dnsGuardV4.ready() || !dev.dnsGuardV6.ready() || st.commits != 2 {
		t.Fatalf("both replacements should be committed before retirement: v4=%+v v6=%+v commits=%d",
			dev.dnsGuardV4, dev.dnsGuardV6, st.commits)
	}
	st.failDeleteX = false
	if err := dev.syncDNSGuard(true); err == nil {
		t.Fatal("expected active fallback warning")
	} else if degraded, _ := IsDegradedDNSGuardOnly(err); !degraded {
		t.Fatalf("expected degraded-ready after cleanup retry, got %v", err)
	}
	if st.commits != 2 {
		t.Fatalf("cleanup retry must not rebuild live rules, commits=%d", st.commits)
	}
	for _, bin := range []string{"iptables", "ip6tables"} {
		if !slices.Equal(st.outputJumps[bin], []string{exitDNSIPTablesChain}) {
			t.Fatalf("%s wrong OUTPUT hooks after cleanup retry: %v", bin, st.outputJumps[bin])
		}
	}
}

func TestLinuxFirewallReloadDetectedAndRecoveredForNFTAndIPTables(t *testing.T) {
	// 1. Primary nft guard wiped by firewall reload -> detected and rebuilt.
	nftAlive := false
	nftInstalls := 0
	nftDev := &linuxTUN{
		name: "acktier0",
		dnsLookPathFn: func(bin string) (string, error) {
			return "/usr/sbin/" + bin, nil
		},
		dnsCmdFn: func(string, ...string) error {
			return errors.New("No chain/target/match by that name")
		},
		nftOwnedFn: func() (bool, error) { return nftAlive, nil },
		nftInstallFn: func() error {
			nftInstalls++
			nftAlive = true
			return nil
		},
		nftVerifyFn: func() bool { return nftAlive },
	}
	if err := nftDev.syncDNSGuard(true); err != nil {
		t.Fatalf("initial nft syncDNSGuard(true) failed: %v", err)
	}
	if !nftDev.dnsCurrent || nftInstalls != 1 {
		t.Fatalf("expected nft installed once, current=%v installs=%d", nftDev.dnsCurrent, nftInstalls)
	}
	// Steady state verify passes without unnecessary reinstall.
	if err := nftDev.syncDNSGuard(true); err != nil || nftInstalls != 1 {
		t.Fatalf("steady nft verify should not reinstall: err=%v installs=%d", err, nftInstalls)
	}
	// Simulate host firewall reload wiping the nft table.
	nftAlive = false
	if err := nftDev.syncDNSGuard(true); err != nil {
		t.Fatalf("nft reload recovery failed: %v", err)
	}
	if !nftDev.dnsCurrent || nftInstalls != 2 || !nftAlive {
		t.Fatalf("expected nft rebuilt after firewall reload: current=%v installs=%d alive=%v", nftDev.dnsCurrent, nftInstalls, nftAlive)
	}

	// 2. Fallback iptables/ip6tables OUTPUT jump or rules wiped by firewall reload -> detected and atomically re-committed.
	st := newFakeIPTablesState()
	iptDev := &linuxTUN{
		name: "acktier0",
		dnsLookPathFn: func(bin string) (string, error) {
			return "/usr/sbin/" + bin, nil
		},
		dnsCmdFn:     st.exec,
		dnsOutputFn:  st.output,
		dnsRestoreFn: st.restore,
		nftOwnedFn:   func() (bool, error) { return false, nil },
		nftInstallFn: func() error { return errors.New("nft unavailable") },
	}
	if err := iptDev.syncDNSGuard(true); err == nil {
		t.Fatal("expected degraded fallback warning")
	} else if degraded, allows := IsDegradedDNSGuardOnly(err); !degraded || !allows {
		t.Fatalf("expected degraded-only with underlay allowed, got (%v, %v) err=%v", degraded, allows, err)
	}
	if st.commits != 2 {
		t.Fatalf("expected 2 initial commits, got %d", st.commits)
	}
	// Steady re-check should keep commits unchanged when live rules are intact.
	if err := iptDev.syncDNSGuard(true); err == nil {
		t.Fatal("expected degraded warning on steady re-check")
	} else if degraded, _ := IsDegradedDNSGuardOnly(err); !degraded {
		t.Fatalf("expected degraded warning, got %v", err)
	}
	if st.commits != 2 {
		t.Fatalf("steady iptables verify should not re-commit intact chains, commits=%d", st.commits)
	}

	// Simulate firewall reload: IPv4 loses OUTPUT jump; IPv6 loses chain rules.
	st.outputJumps["iptables"] = nil
	st.chains["ip6tables:"+exitDNSIPTablesChain] = []string{"-A ACKTIER_EXIT_DNS -o lo -j RETURN"}

	if err := iptDev.syncDNSGuard(true); err == nil {
		t.Fatal("expected degraded warning after fallback rebuild")
	} else if degraded, allows := IsDegradedDNSGuardOnly(err); !degraded || !allows {
		t.Fatalf("expected degraded-ready after reload recovery, got (%v, %v) err=%v", degraded, allows, err)
	}
	if st.commits != 4 {
		t.Fatalf("expected both families re-committed after firewall reload, commits=%d", st.commits)
	}
	if !iptDev.verifyIPTablesDNSGuard("iptables") || !iptDev.verifyIPTablesDNSGuard("ip6tables") {
		t.Fatal("expected both iptables and ip6tables rules fully verified after rebuild")
	}

	// 3. OUTPUT jump order drift: a foreign rule inserted ahead of ACKTIER_EXIT_DNS
	// must be detected and atomically fixed (moved back to rule #1 with no duplicate jump).
	st.outputPreamble["iptables"] = []string{"-A OUTPUT -p udp --dport 53 -j ACCEPT"}
	if iptDev.verifyIPTablesDNSGuard("iptables") {
		t.Fatal("verifyIPTablesDNSGuard must fail when a foreign rule precedes ACKTIER_EXIT_DNS in OUTPUT")
	}
	if err := iptDev.syncDNSGuard(true); err == nil {
		t.Fatal("expected degraded warning after fixing OUTPUT jump drift")
	} else if degraded, _ := IsDegradedDNSGuardOnly(err); !degraded {
		t.Fatalf("expected degraded-ready after fixing OUTPUT jump drift, got %v", err)
	}
	if st.commits != 5 {
		t.Fatalf("expected atomic re-commit for drifted IPv4 OUTPUT order, commits=%d", st.commits)
	}
	if !slices.Equal(st.outputJumps["iptables"], []string{exitDNSIPTablesChain}) {
		t.Fatalf("expected single ACKTIER_EXIT_DNS jump at OUTPUT #1, got %v", st.outputJumps["iptables"])
	}
}

func TestLinuxNFTProbeErrorDegradesCleanlyWhenDualStackIPTablesSucceeds(t *testing.T) {
	st := newFakeIPTablesState()
	dev := &linuxTUN{
		name: "acktier0",
		dnsLookPathFn: func(bin string) (string, error) {
			return "/usr/sbin/" + bin, nil
		},
		dnsCmdFn:     st.exec,
		dnsOutputFn:  st.output,
		dnsRestoreFn: st.restore,
		nftOwnedFn: func() (bool, error) {
			return false, errors.New("nft netlink query failed")
		},
		nftInstallFn: func() error {
			return errors.New("nft table create failed")
		},
	}

	err := dev.syncDNSGuard(true)
	if err == nil {
		t.Fatal("expected degraded warning when nft probe fails and iptables succeeds")
	}
	degraded, allowsUnderlay := IsDegradedDNSGuardOnly(err)
	if !degraded || !allowsUnderlay {
		t.Fatalf("nft probe failure with working dual-stack iptables must be degraded-only (true, true), got (%v, %v) err=%v",
			degraded, allowsUnderlay, err)
	}
	if !dev.dnsGuardV4.ready() || !dev.dnsGuardV6.ready() {
		t.Fatalf("expected dual-stack fallback ready, got v4=%+v v6=%+v", dev.dnsGuardV4, dev.dnsGuardV6)
	}
}
