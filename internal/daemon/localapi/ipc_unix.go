//go:build !windows

package localapi

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"time"
)

func systemSocketPath() string {
	if runtime.GOOS == "darwin" {
		return DefaultDarwinSocket
	}
	return DefaultLinuxSocket
}

func userFallbackSocketPath() string {
	if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" {
		return filepath.Join(xdg, "acktier", "acktierd.sock")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("acktier-%d", os.Getuid()), "acktierd.sock")
}

// DefaultIPCAddr returns the default Unix Domain Socket endpoint URI for the host OS.
func DefaultIPCAddr() string {
	return "unix://" + systemSocketPath()
}

// DefaultIPCDialCandidates returns ordered Unix Domain Socket endpoints to probe
// (system daemon socket first, then per-user runtime socket).
func DefaultIPCDialCandidates() []string {
	return []string{
		"unix://" + systemSocketPath(),
		"unix://" + userFallbackSocketPath(),
	}
}

type unixCleanListener struct {
	net.Listener
	path string
}

func (l *unixCleanListener) Close() error {
	err := l.Listener.Close()
	_ = os.Remove(l.path)
	return err
}

func listenUnixPath(sockPath string, worldAccessible bool) (net.Listener, error) {
	dirMode := os.FileMode(0o700)
	sockMode := os.FileMode(0o600)
	operatorUID := -1
	if worldAccessible {
		dirMode = 0o755
		sockMode = 0o666
		if raw := os.Getenv("ACKTIER_IPC_OPERATOR_UID"); raw != "" && runtime.GOOS == "linux" && os.Geteuid() == 0 {
			uid, err := strconv.ParseUint(raw, 10, 32)
			if err != nil || uid >= 1<<32-1 {
				return nil, fmt.Errorf("invalid Linux desktop operator UID %q", raw)
			}
			operatorUID = int(uid)
			sockMode = 0o600
		}
	}
	if err := os.MkdirAll(filepath.Dir(sockPath), dirMode); err != nil {
		return nil, err
	}
	if st, err := os.Stat(sockPath); err == nil && st.Mode()&os.ModeSocket != 0 {
		probeCtx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		conn, dialErr := (&net.Dialer{}).DialContext(probeCtx, "unix", sockPath)
		cancel()
		if dialErr == nil {
			_ = conn.Close()
			return nil, fmt.Errorf("unix socket %s is already served by a running acktierd instance", sockPath)
		}
		_ = os.Remove(sockPath)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sockPath, sockMode); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, err
	}
	if operatorUID != -1 {
		if err := os.Chown(sockPath, operatorUID, -1); err != nil {
			_ = ln.Close()
			return nil, err
		}
	}
	return &unixCleanListener{Listener: ln, path: sockPath}, nil
}

// ListenIPC binds a Unix Domain Socket listener for acktierd LocalAPI.
// When addr is empty and the current user lacks permission for /run or /var/run,
// it falls back to a private per-user runtime socket.
func ListenIPC(addr string) (net.Listener, string, error) {
	if addr == "" {
		sysPath := systemSocketPath()
		ln, err := listenUnixPath(sysPath, true)
		if err == nil {
			return ln, FormatIPCEndpoint("unix", sysPath), nil
		}
		if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
			userPath := userFallbackSocketPath()
			uLn, uErr := listenUnixPath(userPath, false)
			if uErr != nil {
				return nil, "", uErr
			}
			return uLn, FormatIPCEndpoint("unix", userPath), nil
		}
		return nil, "", err
	}

	kind, target := ParseEndpoint(addr)
	if kind != "unix" || target == "" {
		return nil, "", fmt.Errorf("expected unix socket endpoint, got %q", addr)
	}
	worldAccessible := os.Geteuid() == 0
	ln, err := listenUnixPath(target, worldAccessible)
	if err != nil {
		return nil, "", err
	}
	return ln, FormatIPCEndpoint("unix", target), nil
}

// DialIPC connects to a local Unix Domain Socket endpoint.
func DialIPC(ctx context.Context, addr string) (net.Conn, error) {
	kind, target := ParseEndpoint(addr)
	if kind != "unix" || target == "" {
		return nil, fmt.Errorf("expected unix socket endpoint, got %q", addr)
	}
	return (&net.Dialer{}).DialContext(ctx, "unix", target)
}
