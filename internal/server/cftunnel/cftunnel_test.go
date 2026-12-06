package cftunnel

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_CFTUNNEL_HELPER") != "1" {
		return
	}

	// Extract arguments passed after "--".
	var args []string
	for i, a := range os.Args {
		if a == "--" {
			args = os.Args[i+1:]
			break
		}
	}

	mode := os.Getenv("CFTUNNEL_HELPER_MODE")
	switch mode {
	case "quick-ok":
		expectedTarget := os.Getenv("CFTUNNEL_HELPER_TARGET")
		wantArgs := []string{"tunnel", "--no-autoupdate", "--url", expectedTarget}
		if !slices.Equal(args, wantArgs) {
			fmt.Fprintf(os.Stderr, "unexpected quick tunnel args: got %v, want %v\n", args, wantArgs)
			os.Exit(2)
		}
		fmt.Fprintln(os.Stderr, "2026-01-01T00:00:00Z INF Requesting new quick Tunnel on trycloudflare.com...")
		fmt.Fprintln(os.Stderr, "2026-01-01T00:00:00Z INF +--------------------------------------------------------------------------------------------+")
		fmt.Fprintln(os.Stderr, "2026-01-01T00:00:00Z INF |  Your quick Tunnel has been created! Visit it at (it may take some time to be reachable):  |")
		fmt.Fprintln(os.Stderr, "2026-01-01T00:00:00Z INF |  https://acktier-demo-123.trycloudflare.com                                                |")
		fmt.Fprintln(os.Stderr, "2026-01-01T00:00:00Z INF +--------------------------------------------------------------------------------------------+")
		fmt.Fprintln(os.Stdout, "registered tunnel connection")
		waitForSignal()
		os.Exit(0)

	case "quick-exit":
		fmt.Fprintln(os.Stderr, "ERR failed to create quick tunnel: edge unreachable")
		os.Exit(1)

	case "quick-hang":
		fmt.Fprintln(os.Stderr, "INF starting quick tunnel without printing url...")
		waitForSignal()
		os.Exit(0)

	case "named-supervise":
		wantArgs := []string{"tunnel", "--no-autoupdate", "run"}
		if !slices.Equal(args, wantArgs) {
			fmt.Fprintf(os.Stderr, "unexpected named tunnel args: got %v, want %v\n", args, wantArgs)
			os.Exit(2)
		}
		token := os.Getenv("TUNNEL_TOKEN")
		if token == "" {
			fmt.Fprintln(os.Stderr, "missing TUNNEL_TOKEN in env")
			os.Exit(3)
		}
		for _, a := range os.Args {
			if strings.Contains(a, token) {
				fmt.Fprintln(os.Stderr, "token leaked into command line args")
				os.Exit(4)
			}
		}

		if inspectPath := os.Getenv("CFTUNNEL_HELPER_INSPECT_FILE"); inspectPath != "" {
			record := fmt.Sprintf("token=%s\nargs=%s\n", token, strings.Join(args, " "))
			_ = os.WriteFile(inspectPath, []byte(record), 0o600)
		}

		counterPath := os.Getenv("CFTUNNEL_HELPER_COUNTER_FILE")
		count := appendCounter(counterPath)
		// Deliberately echo token in stderr to verify Manager redacts logs defensively.
		fmt.Fprintf(os.Stderr, "INF named tunnel attempt=%d debug=%s\n", count, token)
		if count < 3 {
			fmt.Fprintf(os.Stderr, "ERR simulated crash on attempt %d\n", count)
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "INF named tunnel steady")
		waitForSignal()
		os.Exit(0)

	default:
		fmt.Fprintf(os.Stderr, "unknown helper mode %q\n", mode)
		os.Exit(9)
	}
}

func appendCounter(path string) int {
	if path == "" {
		return 1
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		os.Exit(5)
	}
	_, _ = f.WriteString("x")
	_ = f.Close()

	data, err := os.ReadFile(path)
	if err != nil {
		os.Exit(6)
	}
	return len(data)
}

func waitForSignal() {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-sigCh:
			return
		case <-ticker.C:
			// Emit periodic output to ensure parent keeps draining pipes.
			fmt.Fprintln(os.Stdout, "heartbeat")
		}
	}
}

func helperConfig(t *testing.T, mode string) Config {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("GO_WANT_CFTUNNEL_HELPER", "1")
	t.Setenv("CFTUNNEL_HELPER_MODE", mode)
	return Config{
		Binary:    exe,
		ExtraArgs: []string{"-test.run=^TestHelperProcess$", "--"},
		Logger:    func(string, ...any) {},
	}
}

func TestConfigValidation(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		wantErr string
	}{
		{
			name:    "neither mode configured",
			cfg:     Config{},
			wantErr: "either Token",
		},
		{
			name: "both modes configured",
			cfg: Config{
				Token:       "eyJhbGciOi...",
				QuickTunnel: true,
				TargetURL:   "http://127.0.0.1:8080",
			},
			wantErr: "mutually exclusive",
		},
		{
			name: "quick tunnel missing target url",
			cfg: Config{
				QuickTunnel: true,
			},
			wantErr: "TargetURL is required",
		},
		{
			name: "quick tunnel invalid target url",
			cfg: Config{
				QuickTunnel: true,
				TargetURL:   "not-a-url",
			},
			wantErr: "invalid TargetURL",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mgr, err := New(tc.cfg)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil (mgr=%v)", tc.wantErr, mgr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}

	// Valid configs succeed and populate defaults.
	mQuick, err := New(Config{QuickTunnel: true, TargetURL: "http://127.0.0.1:8080"})
	if err != nil {
		t.Fatalf("valid quick tunnel config failed: %v", err)
	}
	if mQuick.cfg.ReadyTimeout != defaultReadyTimeout {
		t.Fatalf("ReadyTimeout = %v, want %v", mQuick.cfg.ReadyTimeout, defaultReadyTimeout)
	}

	mNamed, err := New(Config{Token: "secret-token"})
	if err != nil {
		t.Fatalf("valid named tunnel config failed: %v", err)
	}
	if mNamed.cfg.RestartDelay != defaultRestartDelay {
		t.Fatalf("RestartDelay = %v, want %v", mNamed.cfg.RestartDelay, defaultRestartDelay)
	}
}

func TestAssetName(t *testing.T) {
	tests := []struct {
		goos    string
		goarch  string
		want    string
		wantTgz bool
		wantErr bool
	}{
		{"linux", "amd64", "cloudflared-linux-amd64", false, false},
		{"linux", "arm64", "cloudflared-linux-arm64", false, false},
		{"linux", "arm", "cloudflared-linux-arm", false, false},
		{"linux", "386", "cloudflared-linux-386", false, false},
		{"windows", "amd64", "cloudflared-windows-amd64.exe", false, false},
		{"windows", "386", "cloudflared-windows-386.exe", false, false},
		{"windows", "arm64", "cloudflared-windows-amd64.exe", false, false},
		{"darwin", "amd64", "cloudflared-darwin-amd64.tgz", true, false},
		{"darwin", "arm64", "cloudflared-darwin-arm64.tgz", true, false},
		{"freebsd", "amd64", "", false, true},
		{"linux", "mips64", "", false, true},
	}

	for _, tc := range tests {
		t.Run(tc.goos+"/"+tc.goarch, func(t *testing.T) {
			got, isTgz, err := AssetName(tc.goos, tc.goarch)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %s/%s, got %q", tc.goos, tc.goarch, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %s/%s: %v", tc.goos, tc.goarch, err)
			}
			if got != tc.want || isTgz != tc.wantTgz {
				t.Fatalf("AssetName(%s,%s) = (%q, %v), want (%q, %v)", tc.goos, tc.goarch, got, isTgz, tc.want, tc.wantTgz)
			}
		})
	}
}

func TestEnsureBinaryAutoDownloadAndCache(t *testing.T) {
	// Clear PATH so a pre-installed system cloudflared cannot shadow auto-download tests.
	t.Setenv("PATH", t.TempDir())

	rawPayload := []byte("#!/bin/sh\necho fake-cloudflared-raw\n")
	tgzPayload := buildTgzArchive(t, map[string][]byte{
		"README.txt":  []byte("ignored readme"),
		"cloudflared": []byte("#!/bin/sh\necho fake-cloudflared-darwin\n"),
	})

	hostAsset, hostIsTgz, err := AssetName(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		t.Fatalf("AssetName(host): %v", err)
	}

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/cloudflared-linux-amd64":
			_, _ = w.Write(rawPayload)
		case "/cloudflared-darwin-arm64.tgz":
			_, _ = w.Write(tgzPayload)
		case "/" + hostAsset:
			if hostIsTgz {
				_, _ = w.Write(tgzPayload)
			} else {
				_, _ = w.Write(rawPayload)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Run("auto download disabled gives actionable error", func(t *testing.T) {
		_, err := EnsureBinary(context.Background(), Config{
			DownloadDir:  t.TempDir(),
			AutoDownload: false,
		})
		if err == nil {
			t.Fatal("expected error when cloudflared is missing and AutoDownload=false")
		}
		if !strings.Contains(err.Error(), "-cf-auto-download") {
			t.Fatalf("error %q should mention -cf-auto-download", err.Error())
		}
	})

	t.Run("raw binary download and cache reuse on host", func(t *testing.T) {
		hits.Store(0)
		dlDir := t.TempDir()
		cfg := Config{
			DownloadDir:     dlDir,
			AutoDownload:    true,
			DownloadBaseURL: srv.URL,
			HTTPClient:      srv.Client(),
			Logger:          func(string, ...any) {},
		}

		firstPath, err := EnsureBinary(context.Background(), cfg)
		if err != nil {
			t.Fatalf("first EnsureBinary: %v", err)
		}
		if hits.Load() != 1 {
			t.Fatalf("expected 1 HTTP hit, got %d", hits.Load())
		}
		gotBytes, err := os.ReadFile(firstPath)
		if err != nil {
			t.Fatalf("read downloaded binary: %v", err)
		}
		wantBytes := rawPayload
		if hostIsTgz {
			wantBytes = []byte("#!/bin/sh\necho fake-cloudflared-darwin\n")
		}
		if !bytes.Equal(gotBytes, wantBytes) {
			t.Fatalf("downloaded bytes mismatch: got %q, want %q", gotBytes, wantBytes)
		}

		// Second call must reuse cached file with zero HTTP hits.
		secondPath, err := EnsureBinary(context.Background(), cfg)
		if err != nil {
			t.Fatalf("second EnsureBinary: %v", err)
		}
		if secondPath != firstPath {
			t.Fatalf("secondPath = %q, want %q", secondPath, firstPath)
		}
		if hits.Load() != 1 {
			t.Fatalf("expected cached reuse with 1 total HTTP hit, got %d", hits.Load())
		}
	})

	t.Run("raw linux binary download and cache reuse", func(t *testing.T) {
		hits.Store(0)
		dlDir := t.TempDir()
		cfg := Config{
			DownloadDir:     dlDir,
			AutoDownload:    true,
			DownloadBaseURL: srv.URL,
			HTTPClient:      srv.Client(),
			Logger:          func(string, ...any) {},
		}

		p1, err := ensureBinaryFor(context.Background(), cfg, "linux", "amd64")
		if err != nil {
			t.Fatalf("ensureBinaryFor linux/amd64: %v", err)
		}
		if filepath.Base(p1) != "cloudflared" {
			t.Fatalf("unexpected filename %q", p1)
		}
		data, err := os.ReadFile(p1)
		if err != nil {
			t.Fatalf("read linux binary: %v", err)
		}
		if !bytes.Equal(data, rawPayload) {
			t.Fatalf("raw binary mismatch")
		}

		p2, err := ensureBinaryFor(context.Background(), cfg, "linux", "amd64")
		if err != nil {
			t.Fatalf("cached ensureBinaryFor linux/amd64: %v", err)
		}
		if p2 != p1 || hits.Load() != 1 {
			t.Fatalf("expected cached reuse: p1=%q p2=%q hits=%d", p1, p2, hits.Load())
		}
	})

	t.Run("darwin tgz extraction and cache reuse", func(t *testing.T) {
		hits.Store(0)
		dlDir := t.TempDir()
		cfg := Config{
			DownloadDir:     dlDir,
			AutoDownload:    true,
			DownloadBaseURL: srv.URL,
			HTTPClient:      srv.Client(),
			Logger:          func(string, ...any) {},
		}

		p1, err := ensureBinaryFor(context.Background(), cfg, "darwin", "arm64")
		if err != nil {
			t.Fatalf("ensureBinaryFor darwin/arm64: %v", err)
		}
		if filepath.Base(p1) != "cloudflared" {
			t.Fatalf("unexpected extracted filename %q", p1)
		}
		data, err := os.ReadFile(p1)
		if err != nil {
			t.Fatalf("read extracted binary: %v", err)
		}
		if string(data) != "#!/bin/sh\necho fake-cloudflared-darwin\n" {
			t.Fatalf("extracted binary content = %q", string(data))
		}

		p2, err := ensureBinaryFor(context.Background(), cfg, "darwin", "arm64")
		if err != nil {
			t.Fatalf("cached ensureBinaryFor darwin/arm64: %v", err)
		}
		if p2 != p1 || hits.Load() != 1 {
			t.Fatalf("expected cached reuse: p1=%q p2=%q hits=%d", p1, p2, hits.Load())
		}
	})
}

func buildTgzArchive(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		hdr := &tar.Header{
			Name:     name,
			Mode:     0o755,
			Size:     int64(len(content)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar WriteHeader(%s): %v", name, err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatalf("tar Write(%s): %v", name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar Close: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip Close: %v", err)
	}
	return buf.Bytes()
}

func TestQuickTunnelLifecycle(t *testing.T) {
	const targetURL = "http://127.0.0.1:8080"
	const wantURL = "https://acktier-demo-123.trycloudflare.com"

	cfg := helperConfig(t, "quick-ok")
	cfg.QuickTunnel = true
	cfg.TargetURL = targetURL
	cfg.ReadyTimeout = 5 * time.Second
	t.Setenv("CFTUNNEL_HELPER_TARGET", targetURL)

	mgr, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	gotURL, err := mgr.Start(context.Background())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if gotURL != wantURL {
		t.Fatalf("Start URL = %q, want %q", gotURL, wantURL)
	}
	if mgr.PublicURL() != wantURL {
		t.Fatalf("PublicURL() = %q, want %q", mgr.PublicURL(), wantURL)
	}
	if !mgr.Running() {
		t.Fatal("expected Running() == true after Start")
	}

	if err := mgr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if mgr.Running() {
		t.Fatal("expected Running() == false after Close")
	}
	// Close must be idempotent.
	if err := mgr.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestQuickTunnelPrematureExit(t *testing.T) {
	cfg := helperConfig(t, "quick-exit")
	cfg.QuickTunnel = true
	cfg.TargetURL = "http://127.0.0.1:8080"
	cfg.ReadyTimeout = 5 * time.Second

	mgr, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer mgr.Close()

	_, err = mgr.Start(context.Background())
	if err == nil {
		t.Fatal("expected error when quick tunnel exits prematurely")
	}
	if !strings.Contains(err.Error(), "exited before quick tunnel URL was ready") {
		t.Fatalf("unexpected error: %v", err)
	}
	if mgr.Running() {
		t.Fatal("expected Running() == false after premature exit")
	}
}

func TestServiceWithdrawsQuickEndpointOnExit(t *testing.T) {
	const target = "http://127.0.0.1:8080"
	t.Setenv("CFTUNNEL_HELPER_TARGET", target)
	cfg := helperConfig(t, "quick-ok")
	events := make(chan bool, 2)
	var mgr *Manager
	svc := NewService(ServiceConfig{
		TargetURL: target,
		NewManager: func(c Config) (*Manager, error) {
			c.Binary, c.ExtraArgs, c.Logger = cfg.Binary, cfg.ExtraArgs, cfg.Logger
			var err error
			mgr, err = New(c)
			return mgr, err
		},
		OnEndpointChange: func(active bool, _, _ string, _ bool) { events <- active },
	})
	defer svc.Close()
	if _, err := svc.Apply(t.Context(), Settings{Mode: "quick"}); err != nil {
		t.Fatal(err)
	}
	if !<-events {
		t.Fatal("quick tunnel endpoint not advertised")
	}
	mgr.Close()
	select {
	case active := <-events:
		if st := svc.Status(); active || st.Running || st.PublicURL != "" || st.LastError == "" {
			t.Fatalf("exited quick tunnel still advertised: %+v", st)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no endpoint withdrawal on process exit")
	}
}

func TestQuickTunnelTimeout(t *testing.T) {
	cfg := helperConfig(t, "quick-hang")
	cfg.QuickTunnel = true
	cfg.TargetURL = "http://127.0.0.1:8080"
	cfg.ReadyTimeout = 200 * time.Millisecond

	mgr, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer mgr.Close()

	_, err = mgr.Start(context.Background())
	if err == nil {
		t.Fatal("expected timeout error when quick tunnel never prints URL")
	}
	if !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("unexpected error: %v", err)
	}
	if mgr.Running() {
		t.Fatal("expected Running() == false after timeout")
	}
}

func TestQuickExitAfterServiceCancellation(t *testing.T) {
	withdrawals := 0
	svc := NewService(ServiceConfig{OnEndpointChange: func(bool, string, string, bool) { withdrawals++ }})
	mgr := &Manager{quickDone: make(chan struct{})}
	svc.mgr = mgr
	// Close cancels the service before acquiring applyMu. Exercise the ordering
	// in which the process exits and its watcher obtains the lock first.
	svc.runCancel()
	close(mgr.quickDone)
	svc.watchQuickExit(mgr, Settings{Mode: "quick"})
	if withdrawals != 0 || svc.Status().LastError != "" {
		t.Fatalf("orderly shutdown reported a crash: withdrawals=%d status=%+v", withdrawals, svc.Status())
	}
}

func TestNamedTunnelEnvOnlyAndCrashSupervision(t *testing.T) {
	const secretToken = "cf-secret-token-do-not-leak-987654321"

	tmpDir := t.TempDir()
	counterFile := filepath.Join(tmpDir, "restarts.count")
	inspectFile := filepath.Join(tmpDir, "inspect.txt")

	t.Setenv("CFTUNNEL_HELPER_COUNTER_FILE", counterFile)
	t.Setenv("CFTUNNEL_HELPER_INSPECT_FILE", inspectFile)

	var logMu sync.Mutex
	var logs []string

	cfg := helperConfig(t, "named-supervise")
	cfg.Token = secretToken
	cfg.RestartDelay = 30 * time.Millisecond
	cfg.Logger = func(format string, args ...any) {
		logMu.Lock()
		defer logMu.Unlock()
		logs = append(logs, fmt.Sprintf(format, args...))
	}

	mgr, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	pubURL, err := mgr.Start(context.Background())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if pubURL != "" {
		t.Fatalf("expected empty PublicURL in Named Tunnel mode, got %q", pubURL)
	}
	if !mgr.Running() {
		t.Fatal("expected Running() == true after Start")
	}

	// Wait until supervisor restarts through 2 simulated crashes and reaches attempt 3.
	deadline := time.Now().Add(5 * time.Second)
	for {
		data, _ := os.ReadFile(counterFile)
		if len(data) >= 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for 3 named tunnel starts; got %d", len(data))
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Verify child received token via TUNNEL_TOKEN env and never on CLI args.
	inspectBytes, err := os.ReadFile(inspectFile)
	if err != nil {
		t.Fatalf("read inspect file: %v", err)
	}
	inspectText := string(inspectBytes)
	if !strings.Contains(inspectText, "token="+secretToken) {
		t.Fatalf("child did not observe TUNNEL_TOKEN in env; inspect=%q", inspectText)
	}
	if !strings.Contains(inspectText, "args=tunnel --no-autoupdate run") {
		t.Fatalf("unexpected child args; inspect=%q", inspectText)
	}

	if err := mgr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if mgr.Running() {
		t.Fatal("expected Running() == false after Close")
	}

	// Verify secretToken NEVER appeared in any log line.
	logMu.Lock()
	defer logMu.Unlock()
	for _, line := range logs {
		if strings.Contains(line, secretToken) {
			t.Fatalf("TUNNEL_TOKEN leaked into logger output: %q", line)
		}
	}
}
