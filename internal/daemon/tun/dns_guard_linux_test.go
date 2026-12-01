//go:build linux

package tun

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

type fakeIPTablesState struct {
	chains      map[string][]string // "iptables:CHAIN" -> rules
	outputJumps map[string][]string // "iptables" -> targets
	failDeleteX bool
	failV6      bool
	log         []string
}

func newFakeIPTablesState() *fakeIPTablesState {
	return &fakeIPTablesState{
		chains:      make(map[string][]string),
		outputJumps: make(map[string][]string),
	}
}

func (f *fakeIPTablesState) exec(bin string, args ...string) error {
	f.log = append(f.log, bin+" "+strings.Join(args, " "))
	if bin == "ip6tables" && f.failV6 {
		return errors.New("ip6tables kernel module missing")
	}
	if len(args) < 2 || args[0] != "-w" {
		return errors.New("unexpected args")
	}
	op := args[1]
	switch op {
	case "-N":
		key := bin + ":" + args[2]
		if _, exists := f.chains[key]; exists {
			return errors.New("iptables: Chain already exists.")
		}
		f.chains[key] = nil
		return nil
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
	case "-A":
		key := bin + ":" + args[2]
		if _, exists := f.chains[key]; !exists {
			return errors.New("iptables: No chain/target/match by that name.")
		}
		f.chains[key] = append(f.chains[key], strings.Join(args[3:], " "))
		return nil
	case "-I":
		// -w -I OUTPUT 1 -j CHAIN
		target := args[5]
		f.outputJumps[bin] = append([]string{target}, f.outputJumps[bin]...)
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
	case "-E":
		oldKey := bin + ":" + args[2]
		newKey := bin + ":" + args[3]
		rules, exists := f.chains[oldKey]
		if !exists {
			return errors.New("iptables: No chain/target/match by that name.")
		}
		delete(f.chains, oldKey)
		f.chains[newKey] = rules
		for i, t := range f.outputJumps[bin] {
			if t == args[2] {
				f.outputJumps[bin][i] = args[3]
			}
		}
		return nil
	}
	return nil
}

func TestLinuxIPTablesUnlinkSuccessDeleteFailureThenReenable(t *testing.T) {
	st := newFakeIPTablesState()
	dev := &linuxTUN{
		name: "acktier0",
		dnsLookPathFn: func(bin string) (string, error) {
			return "/usr/sbin/" + bin, nil
		},
		dnsCmdFn: st.exec,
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

	// 3. Re-enable MUST NOT skip: rebuilds via atomic staging chain and re-hooks OUTPUT!
	st.failDeleteX = false
	err = dev.syncDNSGuard(true)
	if degraded, allows := IsDegradedDNSGuardOnly(err); !degraded || !allows {
		t.Fatalf("expected re-enable to succeed via staging chain, got (%v, %v) err=%v", degraded, allows, err)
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

	// Also verify live atomic swap when restarting with a surviving hooked chain while nft stays unavailable:
	// fakeIPTablesState fails if -F is ever called on a chain currently hooked into OUTPUT.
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
}
