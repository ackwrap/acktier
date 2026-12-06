//go:build linux

package service

import (
	"context"
	"errors"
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

// IsServiceProcess recognizes the AckTier system unit or an explicit launcher marker.
func IsServiceProcess() bool {
	cgroups, _ := os.ReadFile("/proc/self/cgroup")
	return isLinuxServiceProcess(os.Getenv("ACKTIER_SYSTEM_SERVICE"), linuxSystemdCgroup(string(cgroups)))
}

func isLinuxServiceProcess(marker, cgroup string) bool {
	switch marker {
	case "0":
		return false
	case "1":
		return true
	}
	if strings.HasPrefix(cgroup, "/user.slice/") {
		return false
	}
	for _, unit := range strings.Split(cgroup, "/") {
		if unit == LinuxUnitName {
			return true
		}
	}
	return false
}

func linuxSystemdCgroup(entries string) string {
	var unified string
	for _, entry := range strings.Split(entries, "\n") {
		_, fields, ok := strings.Cut(entry, ":")
		if !ok {
			continue
		}
		controllers, path, ok := strings.Cut(fields, ":")
		if !ok {
			continue
		}
		switch controllers {
		case "name=systemd":
			return path
		case "":
			unified = path
		}
	}
	return unified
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
	var ipcSettings string
	if opts.IPCOperatorUID != "" {
		ipcSettings = "UMask=0077\nEnvironment=ACKTIER_IPC_OPERATOR_UID=" + opts.IPCOperatorUID + "\n"
	}
	return fmt.Sprintf(`[Unit]
Description=AckTier Mesh Network Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=ACKTIER_SYSTEM_SERVICE=1
%sExecStart=%s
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
`, ipcSettings, strings.Join(quoted, " "))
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
	if norm.IPCOperatorUID != "" {
		uid, err := strconv.ParseUint(norm.IPCOperatorUID, 10, 32)
		if err != nil || uid >= 1<<32-1 {
			return fmt.Errorf("invalid Linux desktop operator UID %q", norm.IPCOperatorUID)
		}
		norm.IPCOperatorUID = strconv.FormatUint(uid, 10)
	}
	if err := os.MkdirAll(filepath.Dir(norm.StatePath), 0o700); err != nil {
		return fmt.Errorf("prepare state directory: %w", err)
	}
	unit := RenderSystemdUnit(norm)
	return installLinuxUnit(systemdUnitPath, unit, norm.VerifyNewUnit)
}

func installLinuxUnit(path, unit string, verify func() error) (result error) {
	flags := os.O_CREATE | os.O_WRONLY | os.O_TRUNC
	if verify != nil {
		flags |= os.O_EXCL
	}
	f, err := os.OpenFile(path, flags, 0o644)
	if err != nil {
		return fmt.Errorf("write %s (run as root): %w", path, err)
	}
	enableAttempted := false
	if verify != nil {
		defer func() {
			if result == nil {
				return
			}
			if enableAttempted {
				if out, err := exec.Command("systemctl", "disable", "--now", LinuxUnitName).CombinedOutput(); err != nil {
					result = errors.Join(result, fmt.Errorf("undo service startup: %w (%s)", err, strings.TrimSpace(string(out))))
					return // Do not allow a desktop restart alongside a potentially live unit.
				}
			}
			if err := os.Remove(path); err != nil {
				result = errors.Join(result, err)
				return
			}
			result = errors.Join(result, exec.Command("systemctl", "daemon-reload").Run())
		}()
	}
	_, writeErr := f.WriteString(unit)
	if err := errors.Join(writeErr, f.Close()); err != nil {
		return err
	}
	if out, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	enableAttempted = true
	if out, err := exec.Command("systemctl", "enable", "--now", LinuxUnitName).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl enable --now %s: %w (%s)", LinuxUnitName, err, strings.TrimSpace(string(out)))
	}
	if verify != nil {
		return verify()
	}
	return nil
}

// Uninstall stops, disables, and removes /etc/systemd/system/acktierd.service.
func Uninstall() error {
	if _, err := os.Stat(systemdUnitPath); err == nil {
		if out, err := exec.Command("systemctl", "disable", "--now", LinuxUnitName).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl disable --now %s: %w (%s)", LinuxUnitName, err, strings.TrimSpace(string(out)))
		}
		if err := os.Remove(systemdUnitPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove %s: %w", systemdUnitPath, err)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if out, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %w (%s)", err, strings.TrimSpace(string(out)))
	}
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
	if os.IsNotExist(err) {
		return info, nil
	}
	if err != nil {
		return info, err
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
