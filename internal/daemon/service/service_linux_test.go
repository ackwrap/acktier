//go:build linux

package service

import (
	"strings"
	"testing"
)

func TestIsLinuxServiceProcess(t *testing.T) {
	tests := []struct {
		name         string
		euid         int
		ppid         int
		marker       string
		invocationID string
		want         bool
	}{
		{
			name:         "desktop user session inheriting INVOCATION_ID",
			euid:         1000,
			ppid:         2061,
			invocationID: "abcdef123456",
			want:         false,
		},
		{
			name:         "unprivileged process even with marker",
			euid:         1000,
			ppid:         1,
			marker:       "1",
			invocationID: "abcdef123456",
			want:         false,
		},
		{
			name:         "interactive sudo daemon inheriting INVOCATION_ID",
			euid:         0,
			ppid:         4321,
			invocationID: "abcdef123456",
			want:         false,
		},
		{
			name:         "legacy root systemd unit without explicit marker",
			euid:         0,
			ppid:         1,
			invocationID: "abcdef123456",
			want:         true,
		},
		{
			name:   "root systemd unit with explicit marker",
			euid:   0,
			ppid:   1,
			marker: "1",
			want:   true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isLinuxServiceProcess(tc.euid, tc.ppid, tc.marker, tc.invocationID); got != tc.want {
				t.Fatalf("isLinuxServiceProcess(%d, %d, %q, %q) = %v, want %v",
					tc.euid, tc.ppid, tc.marker, tc.invocationID, got, tc.want)
			}
		})
	}
}

func TestRenderSystemdUnitSetsServiceMarker(t *testing.T) {
	unit := RenderSystemdUnit(InstallOptions{
		ExePath:   "/usr/lib/acktier-desktop/acktierd",
		StatePath: "/var/lib/acktier/acktierd-state.json",
		IPCAddr:   "unix:///run/acktier/acktierd.sock",
	})
	if !strings.Contains(unit, "Environment=ACKTIER_SYSTEM_SERVICE=1") {
		t.Fatalf("rendered unit missing service marker:\n%s", unit)
	}
}
