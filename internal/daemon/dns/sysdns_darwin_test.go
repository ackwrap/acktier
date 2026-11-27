package dns

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestDarwinDNSRefreshAndRecoveryAfterRestart(t *testing.T) {
	const ethernet = "Ethernet"
	const wifi = "Wi-Fi"
	const usb = "USB Ethernet"
	const disabled = "*Disabled Ethernet"
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	journal := filepath.Join(dir, "exit-dns.json")
	config := map[string][]string{
		ethernet: {"192.0.2.53", "2001:db8::53"},
		wifi:     nil,
		disabled: {"198.51.100.53"},
	}
	magic := []string{MagicDNSIPv4.String()}
	var failRestore bool
	run := func(args ...string) (string, error) {
		switch args[0] {
		case "-listallnetworkservices":
			return "An asterisk (*) denotes that a network service is disabled.\n" +
				strings.Join(slices.Sorted(maps.Keys(config)), "\n"), nil
		case "-getdnsservers":
			if len(config[args[1]]) == 0 {
				return "There aren't any DNS Servers set on " + args[1] + ".", nil
			}
			return strings.Join(config[args[1]], "\n"), nil
		case "-setdnsservers":
			service, next := args[1], args[2:]
			if slices.Equal(next, magic) {
				before, err := readDarwinDNSJournal(journal)
				if err != nil {
					t.Fatalf("DNS change ran before its journal was written: %v", err)
				}
				if original, present := before[service]; !present || !slices.Equal(original.Before, config[service]) {
					t.Fatalf("wrong backup for %q: %v", service, before)
				}
			} else if failRestore && service == wifi {
				return "", errors.New("could not restore Wi-Fi")
			}
			if slices.Equal(next, []string{"Empty"}) {
				next = nil
			}
			config[service] = slices.Clone(next)
			return "", nil
		default:
			return "", fmt.Errorf("unexpected networksetup command %v", args)
		}
	}
	owner := SystemDNS{journal: journal, command: run}
	if err := owner.Enable("utun9"); err != nil {
		t.Fatal(err)
	}
	assertDNS := func(service string, want []string) {
		t.Helper()
		if got := config[service]; !slices.Equal(got, want) {
			t.Errorf("%s DNS = %v, want %v", service, got, want)
		}
	}
	assertDNS(ethernet, magic)
	assertDNS(wifi, magic)
	assertDNS(disabled, []string{"198.51.100.53"})

	config[usb] = []string{"203.0.113.53"}
	if err := owner.Refresh(); err != nil {
		t.Fatal(err)
	}
	assertDNS(usb, magic)

	stopped := SystemDNS{journal: journal, command: run}
	if err := stopped.Disable(); err != nil {
		t.Fatal(err)
	}
	assertDNS(ethernet, magic)
	assertDNS(wifi, magic)
	assertDNS(usb, magic)

	// Simulate the kernel releasing the owner's lock after a crash.
	if err := owner.lock.Close(); err != nil {
		t.Fatal(err)
	}
	config[ethernet] = []string{"192.0.2.54"} // Changed outside AckTier.
	failRestore = true
	if err := stopped.Disable(); err == nil {
		t.Fatal("expected the Wi-Fi restore failure")
	}
	assertDNS(ethernet, []string{"192.0.2.54"})
	assertDNS(usb, []string{"203.0.113.53"})
	assertDNS(wifi, magic)
	pending, err := readDarwinDNSJournal(journal)
	if _, present := pending[wifi]; err != nil || len(pending) != 1 || !present {
		t.Fatalf("the failed Wi-Fi restore should be the only journal entry: %v (%v)", pending, err)
	}
	failRestore = false
	if err := stopped.Disable(); err != nil {
		t.Fatal(err)
	}
	assertDNS(wifi, nil)
	if _, err := os.Stat(journal); !os.IsNotExist(err) {
		t.Fatalf("journal still present after recovery: %v", err)
	}
}
