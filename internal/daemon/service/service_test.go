package service

import (
	"reflect"
	"testing"
)

func TestBuildDaemonArgsDefaultsToZeroPortKernelIPC(t *testing.T) {
	args := BuildDaemonArgs(InstallOptions{
		ExePath:   `/opt/acktier/acktierd`,
		StatePath: `/var/lib/acktier/state.json`,
		IPCAddr:   `unix:///run/acktier/acktierd.sock`,
	})
	want := []string{
		"daemon",
		"-state", `/var/lib/acktier/state.json`,
		"-ipc", `unix:///run/acktier/acktierd.sock`,
		"-api=",
	}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("BuildDaemonArgs = %v, want %v", args, want)
	}
}

func TestQueryStatusUnprivileged(t *testing.T) {
	st, err := QueryStatus()
	if err != nil {
		t.Fatalf("QueryStatus returned unexpected error for unprivileged caller: %v", err)
	}
	if st.Backend == "" || st.IPCAddr == "" || st.StatePath == "" {
		t.Fatalf("incomplete StatusInfo: %+v", st)
	}
}
