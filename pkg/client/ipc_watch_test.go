package client

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/localapi"
)

func testIPCEndpoint(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		return fmt.Sprintf(`pipe://\\.\pipe\acktier-test-%d`, time.Now().UnixNano())
	}
	return "unix://" + filepath.Join(t.TempDir(), "acktierd.sock")
}

func TestKernelIPCAuthAndLiveWatchStream(t *testing.T) {
	cfg := DefaultNodeConfig(filepath.Join(t.TempDir(), "state.json"))
	cfg.TUNMode = TUNMemory
	cfg.UDPListenAddr = ""
	cfg.TCPListenAddr = ""
	cfg.HY2ListenAddr = ""
	cfg.AnyTLSListenAddr = ""
	cfg.EnableUPnP = false
	cfg.EnableLANDiscovery = false
	cfg.EnableNetMonitor = false

	node, err := NewNode(cfg)
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer node.Close()

	_, _ = fmt.Fprintln(node.LogWriter(), "[acktierd] boot sequence complete")

	ln, ipcURI, err := localapi.ListenIPC(testIPCEndpoint(t))
	if err != nil {
		t.Fatalf("ListenIPC: %v", err)
	}
	defer ln.Close()

	srv := &http.Server{
		Handler: node.LocalAPIHandler(),
		ConnContext: func(ctx context.Context, _ net.Conn) context.Context {
			return localapi.WithIPCTrustedConn(ctx)
		},
		ReadHeaderTimeout: 5 * time.Second,
	}
	defer srv.Close()
	go func() { _ = srv.Serve(ln) }()

	// 1. DaemonClient over kernel IPC succeeds without any Bearer token file.
	dc := NewDaemonClient(ipcURI, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	st, err := dc.Status(ctx)
	if err != nil {
		t.Fatalf("Status over IPC (%s) failed: %v", ipcURI, err)
	}
	if st.SelfNodeKey == "" {
		t.Fatalf("expected non-empty SelfNodeKey over IPC")
	}

	logs, err := dc.Logs(ctx)
	if err != nil {
		t.Fatalf("Logs over IPC failed: %v", err)
	}
	if len(logs) == 0 || !strings.Contains(logs[0].Message, "boot sequence complete") {
		t.Fatalf("unexpected buffered logs: %+v", logs)
	}

	// 2. Browser Origin header is still rejected even over kernel IPC.
	rawCli := &http.Client{
		Transport: buildIPCTransport(ipcURI),
		Timeout:   3 * time.Second,
	}
	forbidReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://acktier-ipc/local/v1/status", nil)
	forbidReq.Header.Set("Origin", "https://evil.example")
	resp, err := rawCli.Do(forbidReq)
	if err != nil {
		t.Fatalf("Origin check request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 for Origin header on IPC, got %d", resp.StatusCode)
	}

	// 3. Watch streams initial snapshot + real-time pushed log entry concurrently.
	watchCtx, cancelWatch := context.WithCancel(ctx)
	defer cancelWatch()

	gotSnapshot := make(chan DaemonWatchEvent, 1)
	gotLiveLog := make(chan DaemonWatchEvent, 1)
	watchDone := make(chan error, 1)

	go func() {
		watchDone <- dc.Watch(watchCtx, func(ev DaemonWatchEvent) error {
			switch ev.Type {
			case "snapshot":
				select {
				case gotSnapshot <- ev:
				default:
				}
			case "log":
				if ev.Log != nil && strings.Contains(ev.Log.Message, "live peer handshake ok") {
					select {
					case gotLiveLog <- ev:
					default:
					}
					cancelWatch()
				}
			}
			return nil
		})
	}()

	select {
	case snap := <-gotSnapshot:
		if snap.Status == nil || snap.Mesh == nil {
			t.Fatalf("expected Status and Mesh in initial watch snapshot: %+v", snap)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for initial watch snapshot")
	}

	_, _ = fmt.Fprintln(node.LogWriter(), "[engine] live peer handshake ok")

	select {
	case logEv := <-gotLiveLog:
		if logEv.Log.Source != "engine" {
			t.Fatalf("expected log source 'engine', got %q", logEv.Log.Source)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for live pushed log event")
	}

	if err := <-watchDone; err != nil && err != context.Canceled {
		t.Fatalf("Watch exited with unexpected error: %v", err)
	}
}
