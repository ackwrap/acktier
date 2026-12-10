//go:build darwin

package service

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/ackwrap/acktier/internal/daemon/localapi"
)

const launchdPlistPath = "/Library/LaunchDaemons/" + DarwinLabel + ".plist"

// IsServiceProcess reports whether acktierd is running as a root LaunchDaemon under PID 1.
func IsServiceProcess() bool {
	return os.Getppid() == 1 && os.Geteuid() == 0
}

func HasAdministratorAccess() bool { return os.Geteuid() == 0 }

// RunAsService executes runFn until SIGINT/SIGTERM arrives from launchd.
func RunAsService(runFn func(ctx context.Context) error) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return runFn(ctx)
}

func xmlEscape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// RenderLaunchdPlist formats the macOS LaunchDaemon property list for io.acktier.daemon.
func RenderLaunchdPlist(opts InstallOptions) string {
	args := append([]string{opts.ExePath}, BuildDaemonArgs(opts)...)
	var items strings.Builder
	for _, a := range args {
		fmt.Fprintf(&items, "    <string>%s</string>\n", xmlEscape(a))
	}
	logPath := xmlEscape(DefaultServiceLogPath())
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>%s</string>
  <key>ProgramArguments</key>
  <array>
%s  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>%s</string>
  <key>StandardErrorPath</key>
  <string>%s</string>
</dict>
</plist>
`, DarwinLabel, items.String(), logPath, logPath)
}

// Install writes /Library/LaunchDaemons/io.acktier.daemon.plist and bootstraps it in launchd.
func Install(opts InstallOptions) error {
	norm, err := NormalizeOptions(opts)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(norm.StatePath), 0o700); err != nil {
		return fmt.Errorf("prepare state directory: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(DefaultServiceLogPath()), 0o755); err != nil {
		return fmt.Errorf("prepare log directory: %w", err)
	}
	if err := os.MkdirAll("/var/run/acktier", 0o755); err != nil {
		return fmt.Errorf("prepare socket directory: %w", err)
	}
	plist := RenderLaunchdPlist(norm)
	if norm.PreserveConfig {
		return installPackagedLaunchd(norm.ExePath, []byte(plist))
	}
	if err := os.WriteFile(launchdPlistPath, []byte(plist), 0o644); err != nil {
		return fmt.Errorf("write %s (run with sudo): %w", launchdPlistPath, err)
	}
	_ = exec.Command("launchctl", "bootout", "system/"+DarwinLabel).Run()
	if out, err := exec.Command("launchctl", "bootstrap", "system", launchdPlistPath).CombinedOutput(); err != nil {
		return fmt.Errorf("launchctl bootstrap: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func installPackagedLaunchd(exePath string, defaults []byte) error {
	old, err := os.ReadFile(launchdPlistPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	stage, err := os.MkdirTemp(filepath.Dir(launchdPlistPath), ".acktier-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	staged := filepath.Join(stage, filepath.Base(launchdPlistPath))
	data := defaults
	if old != nil {
		data = old
	}
	if err := os.WriteFile(staged, data, 0o644); err != nil {
		return err
	}
	if old != nil {
		// Keep the rest of the property list, including custom state, IPC and flags.
		for _, command := range []string{"Print :ProgramArguments:1", "Set :ProgramArguments:0 " + exePath} {
			out, err := exec.Command("/usr/libexec/PlistBuddy", "-c", command, staged).CombinedOutput()
			if err != nil || (strings.HasPrefix(command, "Print") && strings.TrimSpace(string(out)) != "daemon") {
				return fmt.Errorf("cannot update existing LaunchDaemon: %s", strings.TrimSpace(string(out)))
			}
		}
	}
	wasLoaded := exec.Command("/bin/launchctl", "print", "system/"+DarwinLabel).Run() == nil
	if wasLoaded {
		if err := Stop(); err != nil {
			return err
		}
	}
	if err := os.Rename(staged, launchdPlistPath); err != nil {
		if wasLoaded {
			err = errors.Join(err, Start())
		}
		return err
	}
	if out, err := exec.Command("/bin/launchctl", "bootstrap", "system", launchdPlistPath).CombinedOutput(); err != nil {
		var restoreErr error
		if old != nil {
			restoreErr = os.WriteFile(launchdPlistPath, old, 0o644)
			if restoreErr == nil && wasLoaded {
				restoreErr = Start()
			}
		} else {
			restoreErr = os.Remove(launchdPlistPath)
		}
		return errors.Join(fmt.Errorf("launchctl bootstrap: %w (%s)", err, strings.TrimSpace(string(out))), restoreErr)
	}
	return nil
}

// Uninstall unloads and removes /Library/LaunchDaemons/io.acktier.daemon.plist.
func Uninstall() error {
	_ = exec.Command("launchctl", "bootout", "system/"+DarwinLabel).Run()
	if err := os.Remove(launchdPlistPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove %s: %w", launchdPlistPath, err)
	}
	return nil
}

// Start starts or restarts io.acktier.daemon in launchd.
func Start() error {
	if _, err := os.Stat(launchdPlistPath); err != nil {
		return fmt.Errorf("LaunchDaemon %s is not installed", launchdPlistPath)
	}
	if err := exec.Command("launchctl", "kickstart", "-k", "system/"+DarwinLabel).Run(); err != nil {
		if out, bErr := exec.Command("launchctl", "bootstrap", "system", launchdPlistPath).CombinedOutput(); bErr != nil {
			return fmt.Errorf("launchctl kickstart/bootstrap %s: %w (%s)", DarwinLabel, bErr, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// Stop unloads io.acktier.daemon from launchd without deleting its plist.
func Stop() error {
	if out, err := exec.Command("launchctl", "bootout", "system/"+DarwinLabel).CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		if !strings.Contains(strings.ToLower(msg), "could not find service") {
			return fmt.Errorf("launchctl bootout %s: %w (%s)", DarwinLabel, err, msg)
		}
	}
	return nil
}

// Restart unloads the running job and reloads its existing launchd definition.
func Restart() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("restart LaunchDaemon %s: run as root", DarwinLabel)
	}
	if _, err := os.Stat(launchdPlistPath); err != nil {
		return fmt.Errorf("read LaunchDaemon definition: %w", err)
	}
	if err := Stop(); err != nil {
		return err
	}
	if out, err := exec.Command("launchctl", "bootstrap", "system", launchdPlistPath).CombinedOutput(); err != nil {
		return fmt.Errorf("launchctl bootstrap %s: %w (%s)", DarwinLabel, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// QueryStatus inspects io.acktier.daemon in launchd without requiring root privileges.
func QueryStatus() (StatusInfo, error) {
	info := StatusInfo{
		Backend:     "launchd",
		ServiceName: DarwinLabel,
		State:       "NotInstalled",
		StatePath:   DefaultServiceStatePath(),
		IPCAddr:     localapi.DefaultIPCAddr(),
		LogPath:     DefaultServiceLogPath(),
	}
	raw, err := os.ReadFile(launchdPlistPath)
	if err != nil {
		return info, nil
	}
	info.Installed = true
	info.StatePath = ""
	// The plist written by Install has a single array, ProgramArguments.
	var definition struct {
		Dict struct {
			Args []string `xml:"array>string"`
		} `xml:"dict"`
	}
	if err := xml.Unmarshal(raw, &definition); err == nil {
		info.setDaemonArgs(definition.Dict.Args)
	}
	out, err := exec.Command("launchctl", "print", "system/"+DarwinLabel).CombinedOutput()
	text := string(out)
	if err == nil && strings.Contains(text, "state = running") {
		info.Running = true
		info.State = "Running"
		for _, line := range strings.Split(text, "\n") {
			if _, err := fmt.Sscanf(strings.TrimSpace(line), "pid = %d", &info.PID); err == nil {
				break
			}
		}
		return info, nil
	}
	info.State = "Stopped"
	return info, nil
}
