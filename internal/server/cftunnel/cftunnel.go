package cftunnel

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultReadyTimeout = 25 * time.Second
	defaultRestartDelay = 1 * time.Second
	maxRestartDelay     = 30 * time.Second
	processWaitDelay    = 3 * time.Second
)

var quickTunnelURLPattern = regexp.MustCompile(`https://[a-z0-9-]+\.trycloudflare\.com`)

// Config configures a Cloudflare Tunnel Manager.
type Config struct {
	// Binary is an optional explicit path to cloudflared. If empty, Manager
	// searches PATH, then <DownloadDir>/cloudflared[.exe], and downloads when
	// AutoDownload is true.
	Binary string

	// DownloadDir is the directory used to cache an auto-downloaded cloudflared
	// binary (e.g. ./data/center/bin).
	DownloadDir string

	// AutoDownload downloads the official cloudflared release binary into
	// DownloadDir when no local binary is found.
	AutoDownload bool

	// DownloadBaseURL overrides the GitHub Releases base URL (primarily for tests).
	DownloadBaseURL string

	// HTTPClient is an optional HTTP client used for binary downloads.
	HTTPClient *http.Client

	// Token is a Cloudflare Named Tunnel token. It is passed ONLY via the
	// TUNNEL_TOKEN environment variable, never on the command line and never logged.
	Token string

	// QuickTunnel enables zero-domain ephemeral trycloudflare.com tunnel mode.
	QuickTunnel bool

	// TargetURL is the local origin URL forwarded by Quick Tunnel mode
	// (e.g. http://127.0.0.1:8080).
	TargetURL string

	// ReadyTimeout is the maximum time to wait for Quick Tunnel URL discovery.
	// Defaults to 25s.
	ReadyTimeout time.Duration

	// RestartDelay is the initial restart backoff for Named Tunnel crash
	// supervision. Defaults to 1s and doubles up to 30s.
	RestartDelay time.Duration

	// ExtraArgs are optional arguments prepended before the "tunnel" subcommand.
	ExtraArgs []string

	// Logger receives operational log messages. Defaults to log.Printf.
	// Token is never logged.
	Logger func(format string, args ...any)
}

func (c Config) logger() func(format string, args ...any) {
	if c.Logger != nil {
		return c.Logger
	}
	return log.Printf
}

// Manager supervises a cloudflared subprocess in either Named Tunnel or Quick
// Tunnel mode.
type Manager struct {
	cfg Config

	mu        sync.Mutex
	started   bool
	closed    bool
	publicURL string
	cancel    context.CancelFunc

	running   atomic.Bool
	quickDone chan struct{}
	wg        sync.WaitGroup
}

// New validates cfg and returns a new Manager.
func New(cfg Config) (*Manager, error) {
	cfg.Token = strings.TrimSpace(cfg.Token)
	cfg.TargetURL = strings.TrimSpace(cfg.TargetURL)

	hasToken := cfg.Token != ""
	if !hasToken && !cfg.QuickTunnel {
		return nil, errors.New("cftunnel: either Token (Named Tunnel) or QuickTunnel must be configured")
	}
	if hasToken && cfg.QuickTunnel {
		return nil, errors.New("cftunnel: Token and QuickTunnel are mutually exclusive")
	}

	if cfg.QuickTunnel {
		if cfg.TargetURL == "" {
			return nil, errors.New("cftunnel: TargetURL is required in QuickTunnel mode")
		}
		parsed, err := url.Parse(cfg.TargetURL)
		if err != nil || parsed.Scheme == "" || parsed.Host == "" {
			return nil, fmt.Errorf("cftunnel: invalid TargetURL %q", cfg.TargetURL)
		}
	}

	if cfg.ReadyTimeout <= 0 {
		cfg.ReadyTimeout = defaultReadyTimeout
	}
	if cfg.RestartDelay <= 0 {
		cfg.RestartDelay = defaultRestartDelay
	}
	if cfg.RestartDelay > maxRestartDelay {
		cfg.RestartDelay = maxRestartDelay
	}
	if len(cfg.ExtraArgs) > 0 {
		cfg.ExtraArgs = slices.Clone(cfg.ExtraArgs)
	}

	return &Manager{cfg: cfg, quickDone: make(chan struct{})}, nil
}

// Start resolves (and if enabled downloads) cloudflared, launches the tunnel
// process, and supervises it until ctx is canceled or Close is called.
//
// In Quick Tunnel mode, Start waits up to ReadyTimeout for the trycloudflare.com
// URL and returns it. In Named Tunnel mode, Start returns an empty publicURL.
func (m *Manager) Start(ctx context.Context) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return "", errors.New("cftunnel: manager is closed")
	}
	if m.started {
		m.mu.Unlock()
		return "", errors.New("cftunnel: manager already started")
	}
	runCtx, cancel := context.WithCancel(ctx)
	m.started = true
	m.cancel = cancel
	m.mu.Unlock()

	binary, err := EnsureBinary(runCtx, m.cfg)
	if err != nil {
		cancel()
		return "", err
	}

	if m.cfg.QuickTunnel {
		return m.startQuickTunnel(runCtx, cancel, binary)
	}
	return "", m.startNamedTunnel(runCtx, cancel, binary)
}

// PublicURL returns the discovered Quick Tunnel public URL, or "" if not yet
// discovered or running in Named Tunnel mode.
func (m *Manager) PublicURL() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.publicURL
}

// Running reports whether the tunnel manager is currently active.
func (m *Manager) Running() bool {
	return m.running.Load()
}

// Close stops any running cloudflared process and waits for all background
// goroutines to exit. Close is safe for concurrent use and idempotent.
func (m *Manager) Close() error {
	m.mu.Lock()
	m.closed = true
	cancel := m.cancel
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	m.wg.Wait()
	m.running.Store(false)
	return nil
}

func (m *Manager) startQuickTunnel(runCtx context.Context, cancel context.CancelFunc, binary string) (string, error) {
	args := make([]string, 0, len(m.cfg.ExtraArgs)+4)
	args = append(args, m.cfg.ExtraArgs...)
	args = append(args, "tunnel", "--no-autoupdate", "--url", m.cfg.TargetURL)

	m.mu.Lock()
	if m.closed || runCtx.Err() != nil {
		m.mu.Unlock()
		cancel()
		return "", fmt.Errorf("cftunnel: canceled before starting quick tunnel: %w", ctxErrOrClosed(runCtx))
	}
	m.wg.Add(1)
	m.mu.Unlock()

	cmd, pr, err := m.launchProcess(runCtx, binary, args, nil)
	if err != nil {
		m.wg.Done()
		cancel()
		return "", fmt.Errorf("cftunnel: start quick tunnel: %w", err)
	}

	m.running.Store(true)
	foundCh := make(chan string, 1)
	exitCh := make(chan error, 1)

	go func() {
		defer func() {
			m.running.Store(false)
			close(m.quickDone)
			m.wg.Done()
		}()

		scanDone := make(chan struct{})
		go func() {
			defer close(scanDone)
			m.drainOutput(pr, func(line string) {
				if u := quickTunnelURLPattern.FindString(line); u != "" {
					select {
					case foundCh <- u:
					default:
					}
				}
			})
		}()

		waitErr := cmd.Wait()
		<-scanDone

		if runCtx.Err() == nil {
			if waitErr != nil {
				m.logf("cftunnel: quick tunnel exited: %v", waitErr)
			} else {
				m.logf("cftunnel: quick tunnel exited")
			}
		}
		exitCh <- waitErr
	}()

	timer := time.NewTimer(m.cfg.ReadyTimeout)
	defer timer.Stop()

	select {
	case u := <-foundCh:
		m.mu.Lock()
		m.publicURL = u
		m.mu.Unlock()
		m.logf("cftunnel: quick tunnel ready at %s", u)
		return u, nil

	case waitErr := <-exitCh:
		cancel()
		m.wg.Wait()
		if waitErr != nil {
			return "", fmt.Errorf("cftunnel: cloudflared exited before quick tunnel URL was ready: %w", waitErr)
		}
		return "", errors.New("cftunnel: cloudflared exited unexpectedly before quick tunnel URL was ready")

	case <-timer.C:
		cancel()
		m.wg.Wait()
		return "", fmt.Errorf("cftunnel: timed out after %s waiting for quick tunnel URL", m.cfg.ReadyTimeout)

	case <-runCtx.Done():
		cancel()
		m.wg.Wait()
		return "", fmt.Errorf("cftunnel: canceled while waiting for quick tunnel URL: %w", runCtx.Err())
	}
}

func (m *Manager) startNamedTunnel(runCtx context.Context, cancel context.CancelFunc, binary string) error {
	args := make([]string, 0, len(m.cfg.ExtraArgs)+3)
	args = append(args, m.cfg.ExtraArgs...)
	args = append(args, "tunnel", "--no-autoupdate", "run")
	env := envWithTunnelToken(os.Environ(), m.cfg.Token)

	m.mu.Lock()
	if m.closed || runCtx.Err() != nil {
		m.mu.Unlock()
		cancel()
		return fmt.Errorf("cftunnel: canceled before starting named tunnel: %w", ctxErrOrClosed(runCtx))
	}
	m.wg.Add(1)
	m.mu.Unlock()

	cmd, pr, err := m.launchProcess(runCtx, binary, args, env)
	if err != nil {
		m.wg.Done()
		cancel()
		return fmt.Errorf("cftunnel: start named tunnel: %w", err)
	}

	m.running.Store(true)
	m.logf("cftunnel: started named tunnel")

	go m.superviseNamedTunnel(runCtx, binary, args, env, cmd, pr)
	return nil
}

func (m *Manager) superviseNamedTunnel(
	runCtx context.Context,
	binary string,
	args []string,
	env []string,
	cmd *exec.Cmd,
	pr *os.File,
) {
	defer func() {
		m.running.Store(false)
		m.wg.Done()
	}()

	initialDelay := m.cfg.RestartDelay
	delay := initialDelay
	startedAt := time.Now()

	for {
		if cmd != nil {
			scanDone := make(chan struct{})
			go func(r *os.File) {
				defer close(scanDone)
				m.drainOutput(r, nil)
			}(pr)

			waitErr := cmd.Wait()
			<-scanDone

			if runCtx.Err() != nil {
				return
			}

			if time.Since(startedAt) >= maxRestartDelay {
				delay = initialDelay
			}
			if waitErr != nil {
				m.logf("cftunnel: named tunnel exited (%v); restarting in %s", waitErr, delay)
			} else {
				m.logf("cftunnel: named tunnel exited cleanly; restarting in %s", delay)
			}
		}

		timer := time.NewTimer(delay)
		select {
		case <-runCtx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}

		delay *= 2
		if delay > maxRestartDelay {
			delay = maxRestartDelay
		}

		if runCtx.Err() != nil {
			return
		}

		nextCmd, nextPR, err := m.launchProcess(runCtx, binary, args, env)
		if err != nil {
			if runCtx.Err() != nil {
				return
			}
			m.logf("cftunnel: restart named tunnel failed (%v); retrying in %s", err, delay)
			cmd = nil
			pr = nil
			continue
		}

		cmd = nextCmd
		pr = nextPR
		startedAt = time.Now()
		m.logf("cftunnel: restarted named tunnel")
	}
}

func (m *Manager) launchProcess(ctx context.Context, binary string, args []string, env []string) (*exec.Cmd, *os.File, error) {
	pr, pw, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}

	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Stdout = pw
	cmd.Stderr = pw
	if env != nil {
		cmd.Env = env
	}
	cmd.WaitDelay = processWaitDelay
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if runtime.GOOS == "windows" {
			return cmd.Process.Kill()
		}
		if sigErr := cmd.Process.Signal(os.Interrupt); sigErr != nil {
			return cmd.Process.Kill()
		}
		return nil
	}

	if err := cmd.Start(); err != nil {
		_ = pw.Close()
		_ = pr.Close()
		return nil, nil, err
	}
	// Close parent's write end so pr receives EOF as soon as the child exits.
	_ = pw.Close()
	return cmd, pr, nil
}

func (m *Manager) drainOutput(pr *os.File, onLine func(line string)) {
	defer pr.Close()

	scanner := bufio.NewScanner(pr)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if onLine != nil {
			onLine(line)
		}
		m.logf("cftunnel: %s", line)
	}
	if scanner.Err() != nil {
		_, _ = io.Copy(io.Discard, pr)
	}
}

func (m *Manager) logf(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if m.cfg.Token != "" {
		msg = strings.ReplaceAll(msg, m.cfg.Token, "[REDACTED]")
	}
	m.cfg.logger()("%s", msg)
}

func envWithTunnelToken(base []string, token string) []string {
	out := make([]string, 0, len(base)+1)
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if ok && strings.EqualFold(k, "TUNNEL_TOKEN") {
			continue
		}
		out = append(out, kv)
	}
	out = append(out, "TUNNEL_TOKEN="+token)
	return out
}

func ctxErrOrClosed(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return errors.New("manager closed")
}
