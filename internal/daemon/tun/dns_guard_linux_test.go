//go:build linux

package tun

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestLinuxIPTablesFallbackPartialInstallDeleteFailureAndCrashRecovery(t *testing.T) {
	// 1. Partial install failure: iptables succeeds, ip6tables fails -> IPv4 state must still be recorded and cleaned up.
	failV6 := true
	var calls []string
	dev := &linuxTUN{
		name: "acktier0",
		dnsLookPathFn: func(bin string) (string, error) {
			return "/usr/sbin/" + bin, nil
		},
		dnsCmdFn: func(bin string, args ...string) error {
			calls = append(calls, bin+" "+strings.Join(args, " "))
			if bin == "ip6tables" && failV6 {
				return errors.New("ip6tables kernel module missing")
			}
			if slices.Contains(args, "-C") {
				return errors.New("bad rule")
			}
			return nil
		},
	}

	if err := dev.installIPTablesDNSGuard(); err == nil {
		t.Fatal("expected error when ip6tables fails")
	}
	if !dev.dnsGuardIPv4 || dev.dnsGuardIPv6 {
		t.Fatalf("expected per-family tracking (v4=true, v6=false), got v4=%v v6=%v", dev.dnsGuardIPv4, dev.dnsGuardIPv6)
	}

	// 2. Delete failure must NOT clear dnsGuardIPv4 until confirmed deleted.
	delFail := true
	dev.dnsCmdFn = func(bin string, args ...string) error {
		if slices.Contains(args, "-D") {
			if delFail {
				return errors.New("xtables lock timeout")
			}
			return errors.New("No chain/target/match by that name")
		}
		if slices.Contains(args, "-X") && delFail {
			return errors.New("xtables lock timeout")
		}
		return nil
	}
	if err := dev.removeIPTablesDNSGuard(); err == nil {
		t.Fatal("expected delete error to propagate")
	}
	if !dev.dnsGuardIPv4 {
		t.Fatal("dnsGuardIPv4 must stay true when deletion fails")
	}

	delFail = false
	if err := dev.removeIPTablesDNSGuard(); err != nil {
		t.Fatalf("retry removeIPTablesDNSGuard failed: %v", err)
	}
	if dev.dnsGuardIPv4 {
		t.Fatal("expected dnsGuardIPv4 cleared after confirmed deletion")
	}

	// 3. Partial chain install (-N succeeds, -I OUTPUT fails) must set dirty=true, ready=false so retry still rebuilds.
	failJump := true
	devPartial := &linuxTUN{
		name: "acktier0",
		dnsLookPathFn: func(bin string) (string, error) {
			return "/usr/sbin/" + bin, nil
		},
		dnsCmdFn: func(bin string, args ...string) error {
			if slices.Contains(args, "-C") {
				return errors.New("bad rule")
			}
			if bin == "ip6tables" && slices.Contains(args, "-I") && failJump {
				return errors.New("xtables lock busy")
			}
			return nil
		},
	}
	if err := devPartial.installIPTablesDNSGuard(); err == nil {
		t.Fatal("expected error when ip6tables OUTPUT jump fails")
	}
	if !devPartial.dnsGuardIPv6Dirty || devPartial.dnsGuardIPv6 {
		t.Fatalf("expected v6 dirty=true ready=false after jump failure, got dirty=%v ready=%v", devPartial.dnsGuardIPv6Dirty, devPartial.dnsGuardIPv6)
	}
	if err := devPartial.installIPTablesDNSGuard(); err == nil {
		t.Fatal("retry must NOT skip incomplete v6 chain while jump still fails")
	}
	failJump = false
	if err := devPartial.installIPTablesDNSGuard(); err != nil {
		t.Fatalf("expected retry to complete v6 chain once jump succeeds: %v", err)
	}
	if !devPartial.dnsGuardIPv6 {
		t.Fatal("expected v6 ready=true after successful retry")
	}

	// 4. Crash recovery claims surviving chains as dirty (not ready) so disable cleans them and enable rebuilds them.
	dev2 := &linuxTUN{
		name: "acktier0",
		dnsLookPathFn: func(bin string) (string, error) {
			if bin == "nft" {
				return "", errors.New("not found")
			}
			return "/usr/sbin/" + bin, nil
		},
		dnsCmdFn: func(bin string, args ...string) error {
			if slices.Contains(args, "-L") && slices.Contains(args, exitDNSIPTablesChain) {
				return nil
			}
			return errors.New("unexpected")
		},
	}
	if err := dev2.recoverDNSGuard(); err != nil {
		t.Fatalf("recoverDNSGuard: %v", err)
	}
	if !dev2.dnsGuardIPv4Dirty || !dev2.dnsGuardIPv6Dirty || dev2.dnsGuardIPv4 || dev2.dnsGuardIPv6 {
		t.Fatalf("expected crash recovery to mark dirty=true ready=false on both families, got dirty=(%v,%v) ready=(%v,%v)",
			dev2.dnsGuardIPv4Dirty, dev2.dnsGuardIPv6Dirty, dev2.dnsGuardIPv4, dev2.dnsGuardIPv6)
	}
}
