//go:build windows

package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/localapi"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// IsServiceProcess reports whether the current process was started by the Windows Service Control Manager.
func IsServiceProcess() bool {
	isSvc, err := svc.IsWindowsService()
	return err == nil && isSvc
}

func HasAdministratorAccess() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

type windowsSvcHandler struct {
	runFn func(ctx context.Context) error
}

func (h *windowsSvcHandler) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- h.runFn(ctx)
	}()

	changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}

	for {
		select {
		case err := <-errCh:
			if err != nil && !errors.Is(err, context.Canceled) {
				return true, 1
			}
			return false, 0
		case req := <-r:
			switch req.Cmd {
			case svc.Interrogate:
				changes <- req.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-errCh:
				case <-time.After(15 * time.Second):
				}
				return false, 0
			}
		}
	}
}

// RunAsService hands execution to the Windows Service Control Manager and invokes runFn with a cancellable lifecycle context.
func RunAsService(runFn func(ctx context.Context) error) error {
	return svc.Run(WindowsServiceName, &windowsSvcHandler{runFn: runFn})
}

// Install registers or updates AckTierService in the Windows Service Control Manager (requires Administrator privileges).
func Install(opts InstallOptions) error {
	norm, err := NormalizeOptions(opts)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(norm.StatePath), 0o755); err != nil {
		return fmt.Errorf("prepare service state directory: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(DefaultServiceLogPath()), 0o755); err != nil {
		return fmt.Errorf("prepare service log directory: %w", err)
	}

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect Windows Service Control Manager (run as Administrator): %w", err)
	}
	defer m.Disconnect()

	args := BuildDaemonArgs(norm)
	cfg := mgr.Config{
		DisplayName:      "AckTier Mesh Network Daemon",
		Description:      "AckTier zero-trust encrypted overlay mesh networking engine and local IPC service.",
		ServiceType:      windows.SERVICE_WIN32_OWN_PROCESS,
		ErrorControl:     windows.SERVICE_ERROR_NORMAL,
		StartType:        mgr.StartAutomatic,
		ServiceStartName: "LocalSystem",
	}

	s, openErr := m.OpenService(WindowsServiceName)
	var previousCommand string
	if openErr == nil {
		defer s.Close()
		if norm.PreserveConfig {
			cfg, err = s.Config()
			if err != nil {
				return fmt.Errorf("read Windows service configuration: %w", err)
			}
			oldArgs, err := windows.DecomposeCommandLine(cfg.BinaryPathName)
			if err != nil || len(oldArgs) < 2 || oldArgs[1] != "daemon" {
				return fmt.Errorf("cannot preserve an unrecognized AckTier service command line")
			}
			args = oldArgs[1:]
			if cfg.StartType == mgr.StartDisabled {
				return fmt.Errorf("AckTier service is disabled; enable it before upgrading")
			}
			previousCommand = cfg.BinaryPathName
		}
		if err := stopAndWait(s, 20*time.Second); err != nil {
			return fmt.Errorf("stop Windows service: %w", err)
		}
		cfg.BinaryPathName = windows.ComposeCommandLine(append([]string{norm.ExePath}, args...))
		if norm.PreserveConfig {
			err = updateServiceCommand(s, cfg.BinaryPathName)
		} else {
			err = s.UpdateConfig(cfg)
		}
		if err != nil {
			return fmt.Errorf("update Windows service %s: %w", WindowsServiceName, err)
		}
	} else {
		if !errors.Is(openErr, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return fmt.Errorf("open Windows service: %w", openErr)
		}
		s, err = m.CreateService(WindowsServiceName, norm.ExePath, cfg, args...)
		if err != nil {
			return fmt.Errorf("create Windows service %s: %w", WindowsServiceName, err)
		}
		defer s.Close()
	}

	if previousCommand == "" {
		_ = s.SetRecoveryActions([]mgr.RecoveryAction{
			{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
			{Type: mgr.ServiceRestart, Delay: 15 * time.Second},
			{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		}, 86400)
	}

	err = s.Start()
	if err == nil {
		err = waitForState(s, svc.Running, 10*time.Second)
	}
	if err != nil {
		if previousCommand != "" {
			err = errors.Join(err, updateServiceCommand(s, previousCommand))
		} else if norm.PreserveConfig && openErr != nil {
			err = errors.Join(err, s.Delete())
		}
		return fmt.Errorf("start Windows service %s: %w", WindowsServiceName, err)
	}
	return nil
}

func updateServiceCommand(s *mgr.Service, command string) error {
	path, err := windows.UTF16PtrFromString(command)
	if err != nil {
		return err
	}
	return windows.ChangeServiceConfig(s.Handle, windows.SERVICE_NO_CHANGE, windows.SERVICE_NO_CHANGE,
		windows.SERVICE_NO_CHANGE, path, nil, nil, nil, nil, nil, nil)
}

// Uninstall stops and deletes AckTierService from Windows SCM (requires Administrator privileges).
func Uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect Windows Service Control Manager (run as Administrator): %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(WindowsServiceName)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil
		}
		return err
	}
	defer s.Close()

	if err := stopAndWait(s, 20*time.Second); err != nil {
		return fmt.Errorf("stop Windows service before uninstall: %w", err)
	}
	if err := s.Delete(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		return fmt.Errorf("delete Windows service %s: %w", WindowsServiceName, err)
	}
	return nil
}

// Start starts AckTierService in Windows SCM.
func Start() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect Windows Service Control Manager (run as Administrator): %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(WindowsServiceName)
	if err != nil {
		return fmt.Errorf("open Windows service %s: %w", WindowsServiceName, err)
	}
	defer s.Close()

	st, err := s.Query()
	if err == nil && st.State == svc.Running {
		return nil
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("start Windows service %s: %w", WindowsServiceName, err)
	}
	return waitForState(s, svc.Running, 10*time.Second)
}

// Stop stops AckTierService in Windows SCM.
func Stop() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect Windows Service Control Manager (run as Administrator): %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(WindowsServiceName)
	if err != nil {
		return fmt.Errorf("open Windows service %s: %w", WindowsServiceName, err)
	}
	defer s.Close()
	return stopAndWait(s, 12*time.Second)
}

// Restart obtains both permissions before stopping the existing service.
func Restart() error {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return fmt.Errorf("connect Windows Service Control Manager: %w", err)
	}
	defer windows.CloseServiceHandle(scm)

	name, err := windows.UTF16PtrFromString(WindowsServiceName)
	if err != nil {
		return err
	}
	handle, err := windows.OpenService(scm, name, windows.SERVICE_QUERY_STATUS|windows.SERVICE_STOP|windows.SERVICE_START)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return fmt.Errorf("restart Windows service %s (run as Administrator): %w", WindowsServiceName, err)
	}
	if err != nil {
		return fmt.Errorf("open Windows service %s: %w", WindowsServiceName, err)
	}
	s := &mgr.Service{Name: WindowsServiceName, Handle: handle}
	defer s.Close()

	if err := stopAndWait(s, 20*time.Second); err != nil {
		return fmt.Errorf("stop Windows service %s: %w", WindowsServiceName, err)
	}
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("start Windows service %s: %w", WindowsServiceName, err)
	}
	return waitForState(s, svc.Running, 10*time.Second)
}

// QueryStatus inspects AckTierService using read-only SCM permissions so standard unprivileged desktop users can query it.
func QueryStatus() (StatusInfo, error) {
	info := StatusInfo{
		Backend:     "windows-scm",
		ServiceName: WindowsServiceName,
		State:       "NotInstalled",
		StatePath:   DefaultServiceStatePath(),
		IPCAddr:     localapi.DefaultIPCAddr(),
		LogPath:     DefaultServiceLogPath(),
	}

	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return info, err
	}
	defer windows.CloseServiceHandle(scm)

	name16, err := windows.UTF16PtrFromString(WindowsServiceName)
	if err != nil {
		return info, err
	}
	sh, err := windows.OpenService(scm, name16, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return info, nil
		}
		return info, err
	}
	defer windows.CloseServiceHandle(sh)

	info.Installed = true
	info.StatePath = ""
	if cfgHandle, err := windows.OpenService(scm, name16, windows.SERVICE_QUERY_CONFIG); err == nil {
		configService := mgr.Service{Name: WindowsServiceName, Handle: cfgHandle}
		defer configService.Close()
		if cfg, err := configService.Config(); err == nil {
			if args, err := windows.DecomposeCommandLine(cfg.BinaryPathName); err == nil {
				info.setDaemonArgs(args)
			}
		}
	}
	s := mgr.Service{Name: WindowsServiceName, Handle: sh}
	st, err := s.Query()
	if err != nil {
		return info, err
	}
	info.PID = st.ProcessId
	switch st.State {
	case svc.Running:
		info.Running = true
		info.State = "Running"
	case svc.StartPending:
		info.State = "StartPending"
	case svc.StopPending:
		info.State = "StopPending"
	case svc.Stopped:
		info.State = "Stopped"
	default:
		info.State = fmt.Sprintf("State(%d)", st.State)
	}
	return info, nil
}

func stopAndWait(s *mgr.Service, timeout time.Duration) error {
	st, err := s.Query()
	if err == nil && st.State == svc.Stopped {
		return nil
	}
	if err == nil && st.State == svc.StopPending {
		return waitForState(s, svc.Stopped, timeout)
	}
	if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return err
	}
	return waitForState(s, svc.Stopped, timeout)
}

func waitForState(s *mgr.Service, desired svc.State, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == desired {
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for %s to reach state %v", WindowsServiceName, desired)
}
