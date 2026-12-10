// Package service manages OS-level daemon installation, lifecycle control, and
// service supervision across Windows SCM, Linux systemd, and macOS launchd.
package service

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/ackwrap/acktier/internal/daemon/localapi"
)

const (
	WindowsServiceName = "AckTierService"
	LinuxUnitName      = "acktierd.service"
	DarwinLabel        = "io.acktier.daemon"
)

// InstallOptions defines the binary, state path, IPC endpoint, and optional flags
// persisted into the OS service definition.
type InstallOptions struct {
	ExePath   string
	StatePath string
	IPCAddr   string
	ExtraArgs []string
	// PreserveConfig changes only the executable when upgrading an existing service.
	PreserveConfig bool
	// VerifyNewUnit is used during a Linux desktop handoff. The unit must be
	// absent; if startup or verification fails, undo this installation.
	VerifyNewUnit func() error
	// IPCOperatorUID is the Linux user authorized to control a desktop-installed service.
	IPCOperatorUID string
}

// StatusInfo reports the installation and runtime state of the AckTier OS service.
type StatusInfo struct {
	Backend     string `json:"backend"`
	ServiceName string `json:"serviceName"`
	Installed   bool   `json:"installed"`
	Running     bool   `json:"running"`
	State       string `json:"state"`
	PID         uint32 `json:"pid,omitempty"`
	StatePath   string `json:"statePath"`
	IPCAddr     string `json:"ipcAddr"`
	LogPath     string `json:"logPath"`
}

func (info *StatusInfo) setDaemonArgs(args []string) {
	for i := 0; i < len(args); i++ {
		name, value, inline := strings.Cut(args[i], "=")
		switch strings.TrimLeft(name, "-") {
		case "state", "ipc":
			if !strings.HasPrefix(name, "-") {
				continue
			}
			if !inline && i+1 < len(args) {
				i++
				value = args[i]
			}
			if strings.TrimLeft(name, "-") == "state" {
				info.StatePath = ""
				if filepath.IsAbs(value) {
					info.StatePath = value
				}
			} else {
				info.IPCAddr = value
			}
		}
	}
}

// DefaultServiceStatePath returns the system-wide persistent node state file used when acktierd runs as an OS service.
func DefaultServiceStatePath() string {
	switch runtime.GOOS {
	case "windows":
		pd := strings.TrimSpace(os.Getenv("PROGRAMDATA"))
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(pd, "AckTier", "acktierd-state.json")
	case "darwin":
		return "/Library/Application Support/AckTier/acktierd-state.json"
	default:
		return "/var/lib/acktier/acktierd-state.json"
	}
}

// DefaultServiceLogPath returns the default log file path used when acktierd runs as a background OS service.
func DefaultServiceLogPath() string {
	switch runtime.GOOS {
	case "windows":
		pd := strings.TrimSpace(os.Getenv("PROGRAMDATA"))
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(pd, "AckTier", "acktierd.log")
	case "darwin":
		return "/Library/Logs/AckTier/acktierd.log"
	default:
		return "/var/log/acktier/acktierd.log"
	}
}

// NormalizeOptions fills in platform defaults for omitted InstallOptions fields.
func NormalizeOptions(opts InstallOptions) (InstallOptions, error) {
	if strings.TrimSpace(opts.ExePath) == "" {
		exe, err := os.Executable()
		if err != nil {
			return opts, err
		}
		absExe, absErr := filepath.Abs(exe)
		if absErr == nil {
			exe = absExe
		}
		opts.ExePath = exe
	}
	if strings.TrimSpace(opts.StatePath) == "" {
		opts.StatePath = DefaultServiceStatePath()
	}
	if strings.TrimSpace(opts.IPCAddr) == "" {
		opts.IPCAddr = localapi.DefaultIPCAddr()
	}
	return opts, nil
}

// BuildDaemonArgs produces the CLI argument vector passed to `acktierd` when supervised by an OS service manager.
// By default it binds only the OS-kernel IPC endpoint (-api=) so zero TCP ports are exposed on the host.
func BuildDaemonArgs(opts InstallOptions) []string {
	statePath := strings.TrimSpace(opts.StatePath)
	if statePath == "" {
		statePath = DefaultServiceStatePath()
	}
	ipcAddr := strings.TrimSpace(opts.IPCAddr)
	if ipcAddr == "" {
		ipcAddr = localapi.DefaultIPCAddr()
	}
	args := []string{
		"daemon",
		"-state", statePath,
		"-ipc", ipcAddr,
	}
	hasExplicitAPI := false
	for _, extra := range opts.ExtraArgs {
		trimmed := strings.TrimSpace(extra)
		if trimmed == "-api" || trimmed == "--api" || strings.HasPrefix(trimmed, "-api=") || strings.HasPrefix(trimmed, "--api=") {
			hasExplicitAPI = true
		}
	}
	if !hasExplicitAPI {
		args = append(args, "-api=")
	}
	args = append(args, opts.ExtraArgs...)
	return args
}
