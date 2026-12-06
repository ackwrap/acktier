//go:build linux

package service

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallLinuxUnitHandoffRollback(t *testing.T) {
	dir := t.TempDir()
	unit := filepath.Join(dir, LinuxUnitName)
	log := filepath.Join(dir, "systemctl.log")
	t.Setenv("PATH", dir)
	t.Setenv("CALLS", log)
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte("#!/bin/sh\necho \"$*\" >> \"$CALLS\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	wantErr := errors.New("service did not confirm enrollment")
	if err := installLinuxUnit(unit, "new unit", func() error { return wantErr }); !errors.Is(err, wantErr) {
		t.Fatalf("handoff error = %v", err)
	}
	if _, err := os.Stat(unit); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed handoff left unit on disk: %v", err)
	}
	calls, err := os.ReadFile(log)
	if err != nil || string(calls) != "daemon-reload\nenable --now acktierd.service\ndisable --now acktierd.service\ndaemon-reload\n" {
		t.Fatalf("unexpected systemctl calls %q: %v", calls, err)
	}
	if err := os.WriteFile(unit, []byte("already installed"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := installLinuxUnit(unit, "new unit", func() error { return nil }); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected exclusive creation, got %v", err)
	}
	if got, err := os.ReadFile(unit); err != nil || string(got) != "already installed" {
		t.Fatalf("existing unit changed: %q (%v)", got, err)
	}
}

func TestIsLinuxServiceProcess(t *testing.T) {
	tests := []struct {
		name   string
		marker string
		cgroup string
		want   bool
	}{
		{
			name:   "desktop user session inheriting INVOCATION_ID",
			cgroup: "/user.slice/user-1000.slice/user@1000.service/app.slice/app-acktier.scope",
			want:   false,
		},
		{
			name:   "explicit desktop launch even inside a service",
			marker: "0",
			cgroup: "/system.slice/desktop-host.service",
			want:   false,
		},
		{
			name:   "interactive session inheriting INVOCATION_ID",
			cgroup: "/user.slice/user-1000.slice/session-11.scope",
			want:   false,
		},
		{
			name:   "systemd unit with no explicit marker",
			cgroup: "/system.slice/acktierd.service",
			want:   true,
		},
		{
			name:   "desktop started by another system service",
			cgroup: "/system.slice/display-manager.service",
		},
		{
			name:   "systemd unit with explicit marker",
			marker: "1",
			want:   true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isLinuxServiceProcess(tc.marker, tc.cgroup); got != tc.want {
				t.Fatalf("isLinuxServiceProcess(%q, %q) = %v, want %v",
					tc.marker, tc.cgroup, got, tc.want)
			}
		})
	}
}

func TestLinuxSystemdCgroup(t *testing.T) {
	for _, entries := range []string{
		"0::/system.slice/acktierd.service\n",
		"7:cpu:/\n1:name=systemd:/system.slice/acktierd.service\n",
	} {
		if got := linuxSystemdCgroup(entries); got != "/system.slice/acktierd.service" {
			t.Fatalf("systemd cgroup = %q", got)
		}
	}
}

func TestRenderSystemdUnitSetsServiceMarker(t *testing.T) {
	unit := RenderSystemdUnit(InstallOptions{
		ExePath:        "/usr/lib/acktier-desktop/acktierd",
		StatePath:      "/var/lib/acktier/acktierd-state.json",
		IPCAddr:        "unix:///run/acktier/acktierd.sock",
		IPCOperatorUID: "1000",
	})
	if !strings.Contains(unit, "Environment=ACKTIER_SYSTEM_SERVICE=1") {
		t.Fatalf("rendered unit missing service marker:\n%s", unit)
	}
	if !strings.Contains(unit, "UMask=0077\nEnvironment=ACKTIER_IPC_OPERATOR_UID=1000\n") {
		t.Fatalf("desktop operator access is not persisted:\n%s", unit)
	}
}
