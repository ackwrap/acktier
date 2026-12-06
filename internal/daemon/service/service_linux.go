//go:build linux

package service

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/ackwrap/acktier/internal/daemon/localapi"
)

const systemdUnitPath = "/etc/systemd/system/" + LinuxUnitName

var systemdCommandArg = regexp.MustCompile(`"(?:[^"\\]|\\.)*"|[^"\s]+`)

// IsServiceProcess reports whether acktierd was started under system-level
// systemd supervision (PID 1), excluding desktop user-session processes
// launched under systemd --user that also inherit INVOCATION_ID.
func IsServiceProcess() bool {
	return isLinuxServiceProcess(
		os.Geteuid(),
		os.Getppid(),
		os.Getenv("ACKTIER_SYSTEM_SERVICE"),
		os.Getenv("INVOCATION_ID"),
	)
}

func isLinuxServiceProcess(euid, ppid int, marker, invocationID string) bool {
	if euid != 0 {
		return false
	}
	if marker == "1" {
		return true
	}
	return invocationID != "" && ppid == 1
}

func HasAdministratorAccess() bool { return os.Geteuid() == 0 }

// RunAsService executes runFn until SIGINT/SIGTERM arrives from systemd.
func RunAsService(runFn func(ctx context.Context) error) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return runFn(ctx)
}

// RenderSystemdUnit formats the systemd unit file content for acktierd.service.
func RenderSystemdUnit(opts InstallOptions) string {
	args := BuildDaemonArgs(opts)
	quoted := make([]string, 0, len(args)+1)
	quoted = append(quoted, quoteSystemdArg(opts.ExePath))
	for _, a := range args {
		quoted = append(quoted, quoteSystemdArg(a))
	}
	return fmt.Sprintf(`[Unit]
Description=AckTier Mesh Network Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=ACKTIER_SYSTEM_SERVICE=1
ExecStart=%s
RuntimeDirectory=acktier
RuntimeDirectoryMode=0755
RuntimeDirectoryPreserve=yes
StateDirectory=acktier
StateDirectoryMode=0700
Restart=always
RestartSec=5
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
`, strings.Join(quoted, " "))
}

func quoteSystemdArg(s string) string {
	escaped := strings.ReplaceAll(s, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return `"` + escaped + `"`
}

// Install writes /etc/systemd/system/acktierd.service, reloads systemd, and enables + starts the unit.
func Install(opts InstallOptions) error {
	norm, err := NormalizeOptions(opts)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(norm.StatePath), 0o700); err != nil {
		return fmt.Errorf("prepare state directory: %w", err)
	}
	unit := RenderSystemdUnit(norm)
	if err := os.WriteFile(systemdUnitPath, []byte(unit), 0o644); err != nil {
		return fmt.Errorf("write %s (run as root): %w", systemdUnitPath, err)
	}
	if out, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("systemctl", "enable", "--now", LinuxUnitName).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl enable --now %s: %w (%s)", LinuxUnitName, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Uninstall stops, disables, and removes /etc/systemd/system/acktierd.service.
func Uninstall() error {
	_ = exec.Command("systemctl", "disable", "--now", LinuxUnitName).Run()
	if err := os.Remove(systemdUnitPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove %s: %w", systemdUnitPath, err)
	}
	_ = exec.Command("systemctl", "daemon-reload").Run()
	return nil
}

// Start starts acktierd.service via systemctl.
func Start() error {
	if out, err := exec.Command("systemctl", "start", LinuxUnitName).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl start %s: %w (%s)", LinuxUnitName, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Stop stops acktierd.service via systemctl.
func Stop() error {
	if out, err := exec.Command("systemctl", "stop", LinuxUnitName).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl stop %s: %w (%s)", LinuxUnitName, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Restart restarts the installed unit as one systemd job.
func Restart() error {
	cmd := exec.Command("systemctl", "--no-ask-password", "restart", LinuxUnitName)
	cmd.Env = append(cmd.Environ(), "LC_ALL=C")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl restart %s: %w (%s)", LinuxUnitName, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// QueryStatus reports whether acktierd.service is installed and active under systemd.
func QueryStatus() (StatusInfo, error) {
	info := StatusInfo{
		Backend:     "systemd",
		ServiceName: LinuxUnitName,
		State:       "NotInstalled",
		StatePath:   DefaultServiceStatePath(),
		IPCAddr:     localapi.DefaultIPCAddr(),
		LogPath:     DefaultServiceLogPath(),
	}
	unit, err := os.ReadFile(systemdUnitPath)
	if err != nil {
		return info, nil
	}
	info.Installed = true
	info.StatePath = ""
	out, _ := exec.Command("systemctl", "show", "--property=ActiveState", "--property=MainPID",
		"--property=FragmentPath", "--property=DropInPaths", LinuxUnitName).Output()
	var fragment, dropIns string
	for _, line := range strings.Split(string(out), "\n") {
		key, value, _ := strings.Cut(line, "=")
		switch key {
		case "ActiveState":
			info.State = value
		case "MainPID":
			pid, _ := strconv.ParseUint(value, 10, 32)
			info.PID = uint32(pid)
		case "FragmentPath":
			fragment = value
		case "DropInPaths":
			dropIns = value
		}
	}
	if fragment == systemdUnitPath && dropIns == "" {
		for _, line := range strings.Split(string(unit), "\n") {
			command, ok := strings.CutPrefix(line, "ExecStart=")
			if !ok || strings.ContainsAny(command, "$%") {
				continue
			}
			args := systemdCommandArg.FindAllString(command, -1)
			for i, arg := range args {
				if strings.HasPrefix(arg, `"`) {
					args[i], _ = strconv.Unquote(arg)
				}
			}
			info.setDaemonArgs(args)
		}
	}
	if info.State == "active" {
		info.Running = true
		info.State = "Running"
	} else if info.State == "NotInstalled" || info.State == "" {
		info.State = "Stopped"
	}
	return info, nil
}
