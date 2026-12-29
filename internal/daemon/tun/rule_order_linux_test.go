package tun

import (
	"os"
	"strings"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/linuxnet"
)

func TestLinuxExitRuleOrderNative(t *testing.T) {
	if os.Getenv("ACKTIER_TEST_LINUX_NETNS") != "1" {
		t.Skip("requires an isolated Linux network namespace")
	}
	for _, family := range []string{"-4", "-6"} {
		t.Run(family, func(t *testing.T) {
			addRule := func(rule []string) {
				t.Helper()
				if err := runRouteCommand("ip", append([]string{family, "rule", "add"}, rule...)...); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = runRouteCommand("ip", append([]string{family, "rule", "del"}, rule...)...) })
			}
			if err := checkExitRuleOrder(family); err != nil {
				t.Fatalf("standard policy: %v", err)
			}
			addRule(linuxnet.KernelReturnRule())
			if err := checkExitRuleOrder(family); err != nil {
				t.Fatalf("AckTier return policy: %v", err)
			}
			addRule([]string{"pref", linuxnet.KernelReturnPriority, "lookup", "700"})
			if err := checkExitRuleOrder(family); err == nil || !strings.Contains(err.Error(), linuxnet.KernelReturnPriority) {
				t.Fatalf("same-priority foreign rule was not detected: %v", err)
			}
		})
	}
}

func TestLinuxProxyExitPreflight(t *testing.T) {
	if os.Getenv("ACKTIER_TEST_LINUX_NETNS") != "1" {
		t.Skip("requires an isolated Linux network namespace")
	}
	run := func(name string, args ...string) {
		t.Helper()
		if err := runRouteCommand(name, args...); err != nil {
			t.Fatal(err)
		}
	}
	dev := &linuxTUN{}
	run("nft", "create", "table", "inet", "ackwrap_transition")
	for _, resuming := range []bool{false, true} {
		if err := dev.PreflightExit(resuming); err == nil {
			t.Fatal("allowed takeover between TUN instances")
		}
	}
	run("nft", "delete", "table", "inet", "ackwrap_transition")
	run("nft", "create", "table", "inet", "sing-box")
	t.Cleanup(func() { run("nft", "delete", "table", "inet", "sing-box") })
	run("ip", "-4", "rule", "add", "pref", "1", "lookup", "700")
	for _, resuming := range []bool{false, true} {
		if err := dev.PreflightExit(resuming); err == nil {
			t.Fatal("allowed takeover of a running TUN")
		}
	}
	run("ip", "-4", "rule", "del", "pref", "1", "lookup", "700")
	if err := dev.PreflightExit(true); err != nil {
		t.Fatalf("a table alone must not block exit recovery: %v", err)
	}
}

func TestExitRuleOrderRejectsEarlierForeignPolicy(t *testing.T) {
	const local = `{"priority":0,"src":"all","table":"local"}`
	const main = `{"priority":32766,"src":"all","table":"main"}`
	const owned = `{"priority":10519,"src":"all","fwmark":"0x80000","fwmask":"0x80000","table":"52391"}`
	const foreign = `{"priority":10519,"src":"all","table":"700"}`
	for _, tc := range []struct {
		name, rules string
		wantErr     bool
	}{
		{"standard", local + "," + main, false},
		{"standard with gateway", local + "," + owned + "," + main, false},
		{"foreign earlier route", local + `,{"priority":100,"src":"all","table":"700"},` + main, true},
		{"foreign zero priority", `{"priority":0,"src":"all","table":"main"},` + main, true},
		{"foreign gateway priority", local + "," + foreign + "," + main, true},
		{"foreign after return", local + "," + owned + "," + foreign + "," + main, true},
		{"foreign before return", local + "," + foreign + "," + owned + "," + main, true},
		{"duplicate return", local + "," + owned + "," + owned + "," + main, true},
		{"different mask", local + "," + strings.Replace(owned, `"fwmask":"0x80000"`, `"fwmask":"0x40000"`, 1) + "," + main, true},
		{"extra selector", local + "," + strings.TrimSuffix(owned, "}") + `,"not":true},` + main, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, family := range []string{"-4", "-6"} {
				err := validateExitRuleOrder(family, "["+tc.rules+"]")
				if (err != nil) != tc.wantErr {
					t.Errorf("%s validateExitRuleOrder: %v", family, err)
				}
			}
		})
	}
}
