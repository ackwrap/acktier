package localapi

import (
	"context"
	"net/http"
	"strings"
)

const (
	// DefaultWindowsPipe is the system-wide Windows Named Pipe endpoint for acktierd.
	DefaultWindowsPipe = `\\.\pipe\acktier-daemon`
	// DefaultLinuxSocket is the default Unix Domain Socket path on Linux.
	DefaultLinuxSocket = "/run/acktier/acktierd.sock"
	// DefaultDarwinSocket is the default Unix Domain Socket path on macOS.
	DefaultDarwinSocket = "/var/run/acktier/acktierd.sock"
)

type ipcTrustedContextKey struct{}

// WithIPCTrustedConn marks a connection context as arriving over an OS-kernel-authenticated
// local IPC transport (Windows Named Pipe DACL or Unix Domain Socket).
func WithIPCTrustedConn(ctx context.Context) context.Context {
	return context.WithValue(ctx, ipcTrustedContextKey{}, true)
}

// IsIPCTrustedRequest reports whether r arrived over a kernel-authenticated IPC listener.
func IsIPCTrustedRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	trusted, _ := r.Context().Value(ipcTrustedContextKey{}).(bool)
	return trusted
}

// ParseEndpoint classifies a LocalAPI endpoint string into ("pipe", pipePath),
// ("unix", sockPath), or ("tcp", addrOrURL).
func ParseEndpoint(raw string) (kind string, target string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "tcp", DefaultAddr
	}
	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "pipe://"):
		p := strings.TrimSpace(s[len("pipe://"):])
		if p == "" {
			p = DefaultWindowsPipe
		}
		if !strings.HasPrefix(p, `\\.\pipe\`) {
			p = `\\.\pipe\` + strings.TrimLeft(p, `\/`)
		}
		return "pipe", p
	case strings.HasPrefix(s, `\\.\pipe\`):
		return "pipe", s
	case strings.HasPrefix(lower, "unix://"):
		p := strings.TrimSpace(s[len("unix://"):])
		return "unix", p
	case strings.HasPrefix(s, "/") && strings.HasSuffix(lower, ".sock"):
		return "unix", s
	default:
		return "tcp", s
	}
}

// FormatIPCEndpoint returns a canonical scheme-prefixed URI ("pipe://..." or "unix://...")
// for display and client configuration.
func FormatIPCEndpoint(kind, target string) string {
	switch kind {
	case "pipe":
		return "pipe://" + target
	case "unix":
		return "unix://" + target
	default:
		return target
	}
}
