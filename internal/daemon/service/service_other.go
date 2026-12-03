//go:build !windows && !linux && !darwin

package service

import (
	"context"
	"errors"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/ackwrap/acktier/internal/daemon/localapi"
)

var errUnsupportedOS = errors.New("OS service installer is not supported on " + runtime.GOOS)

func IsServiceProcess() bool { return false }

func HasAdministratorAccess() bool { return false }

func RunAsService(runFn func(ctx context.Context) error) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return runFn(ctx)
}

func Install(InstallOptions) error { return errUnsupportedOS }
func Uninstall() error             { return errUnsupportedOS }
func Start() error                 { return errUnsupportedOS }
func Stop() error                  { return errUnsupportedOS }
func Restart() error               { return errUnsupportedOS }

func QueryStatus() (StatusInfo, error) {
	return StatusInfo{
		Backend:   runtime.GOOS,
		Installed: false,
		Running:   false,
		State:     "Unsupported",
		StatePath: DefaultServiceStatePath(),
		IPCAddr:   localapi.DefaultIPCAddr(),
		LogPath:   DefaultServiceLogPath(),
	}, nil
}
