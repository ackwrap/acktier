package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ackwrap/acktier/pkg/client"
)

func TestForgetServiceEnrollmentIsRetryable(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "service-state.json")
	other := filepath.Join(dir, "trust.json")
	for _, path := range []string{state, other} {
		if err := os.WriteFile(path, []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := forgetServiceEnrollment(state); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatalf("service enrollment still exists: %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatalf("unrelated trust file was removed: %v", err)
	}
}

func TestDesktopOptionsReloadAtDaemonStartup(t *testing.T) {
	state := filepath.Join(t.TempDir(), "node.json")
	args := []string{"-state", state, "-api", "127.0.0.1:42002", "-tun", "memory", "-upnp=false"}
	initial := parseDaemonOptions(args)
	if initial.tunMode != "memory" || initial.enableUPnP {
		t.Fatalf("daemon flags not preserved without desktop options: %+v", initial)
	}
	if err := writeDesktopOptions(state, `{"mtu":"1500","upnp":"true","relay-mode":"on"}`); err != nil {
		t.Fatal(err)
	}
	restarted := parseDaemonOptions(args)
	if restarted.mtu != 1500 || !restarted.enableUPnP || restarted.relayMode != "on" {
		t.Fatalf("restarted daemon did not load updated desktop options: %+v", restarted)
	}
	if restarted.statePath != state || restarted.apiAddr != initial.apiAddr || restarted.tunMode != initial.tunMode {
		t.Fatalf("desktop options changed unrelated daemon flags: %+v", restarted)
	}
}

func TestInvalidDesktopOptionsLeavePreviousSettingsUntouched(t *testing.T) {
	state := filepath.Join(t.TempDir(), "node.json")
	if err := writeDesktopOptions(state, `{"mtu":"1500"}`); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{
		`{"state":"another-profile.json"}`,
		`{"api":"0.0.0.0:41920"}`,
		`{"mtu":"42"}`,
		`{"control-lease-ttl":"not-a-duration"}`,
	} {
		if err := writeDesktopOptions(state, invalid); err == nil {
			t.Fatalf("accepted invalid desktop options %s", invalid)
		}
	}
	if opts := parseDaemonOptions([]string{"-state", state}); opts.mtu != 1500 {
		t.Fatalf("invalid desktop configuration replaced the saved MTU: %d", opts.mtu)
	}
}

func TestEnrollNodeDoesNotElevateHTTPFromStaleDesktopOptions(t *testing.T) {
	state := filepath.Join(t.TempDir(), "node.json")
	if err := writeDesktopOptions(state, `{"insecure-http":"true"}`); err != nil {
		t.Fatal(err)
	}
	err := enrollNode(t.Context(), state, client.UpOptions{
		ServerURL:         "http://192.0.2.10:15662",
		AllowInsecureHTTP: false,
	})
	if err == nil || !strings.Contains(err.Error(), "refusing plaintext http://") {
		t.Fatalf("expected stale insecure-http=true desktop option not to allow plaintext HTTP, got: %v", err)
	}
}
