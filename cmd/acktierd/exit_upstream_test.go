package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ackwrap/acktier/pkg/client"
)

func TestExitUpstreamClassifyAndDaemonFlags(t *testing.T) {
	kind, cmd, rest := classifyCommand([]string{"exit-upstream", "set", "--socks5", "socks5://127.0.0.1:1080"})
	if kind != dispatchSubcommand || cmd != "exit-upstream" || len(rest) != 3 {
		t.Fatalf("classifyCommand(exit-upstream) = (%v, %q, %v)", kind, cmd, rest)
	}

	fs, opts := newDaemonFlagSet()
	if err := fs.Parse([]string{
		"-exit-upstream", "socks5://127.0.0.1:20001, socks5://127.0.0.1:20002",
		"-sub2proxy", "auto",
		"-exit-upstream-mode", "per-flow",
		"-exit-upstream-dns", "1.1.1.1:53,9.9.9.9:53",
	}); err != nil {
		t.Fatalf("parse daemon exit-upstream flags: %v", err)
	}
	euCfg := buildDaemonExitUpstreamConfig(opts)
	if euCfg == nil {
		t.Fatal("expected non-nil ExitUpstreamConfig")
	}
	if len(euCfg.Proxies) != 2 || euCfg.Sub2ProxyURL != "auto" || euCfg.Mode != "per-flow" || len(euCfg.DNSServers) != 2 {
		t.Fatalf("unexpected ExitUpstreamConfig: %+v", euCfg)
	}

	// No exit-upstream flags -> nil config.
	_, emptyOpts := newDaemonFlagSet()
	if got := buildDaemonExitUpstreamConfig(emptyOpts); got != nil {
		t.Fatalf("expected nil ExitUpstreamConfig when flags unset, got %+v", got)
	}
}

func TestExitUpstreamCLISubcommands(t *testing.T) {
	cfg := client.DefaultNodeConfig(filepath.Join(t.TempDir(), "cli-state.json"))
	cfg.TUNMode = client.TUNMemory
	cfg.EnableUPnP = false
	cfg.EnableLANDiscovery = false
	cfg.EnableNetMonitor = false
	cfg.EnablePublicSTUNFallback = false
	cfg.UDPListenAddr = ""
	cfg.TCPListenAddr = ""
	cfg.HY2ListenAddr = ""
	cfg.AnyTLSListenAddr = ""

	node, err := client.NewNode(cfg)
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer node.Close()

	srv := httptest.NewServer(node.LocalAPIHandler())
	defer srv.Close()
	t.Setenv("ACKTIER_LOCAL_TOKEN", node.LocalAPIToken())

	// 1. status (disabled)
	var out bytes.Buffer
	if err := runExitUpstreamTo(&out, srv.URL, []string{"status"}); err != nil {
		t.Fatalf("exit-upstream status: %v", err)
	}
	if !strings.Contains(out.String(), "disabled") {
		t.Fatalf("expected disabled output, got: %s", out.String())
	}

	// 2. set --socks5 ... --json
	out.Reset()
	if err := runExitUpstreamTo(&out, srv.URL, []string{
		"set",
		"--socks5", "socks5://alice:pass@127.0.0.1:21001,socks5://127.0.0.1:21002",
		"--mode", "random",
		"--dns", "1.1.1.1:53",
		"--json",
	}); err != nil {
		t.Fatalf("exit-upstream set: %v", err)
	}
	if strings.Contains(out.String(), "pass") {
		t.Fatalf("password leaked in CLI JSON output: %s", out.String())
	}
	var setStatus client.ExitUpstreamStatus
	if err := json.Unmarshal(out.Bytes(), &setStatus); err != nil {
		t.Fatalf("decode set json: %v", err)
	}
	if !setStatus.Enabled || setStatus.PoolSize != 2 || setStatus.ActiveProxy == "" {
		t.Fatalf("unexpected set status: %+v", setStatus)
	}

	// 3. rotate --json
	out.Reset()
	if err := runExitUpstreamTo(&out, srv.URL, []string{"rotate", "--json"}); err != nil {
		t.Fatalf("exit-upstream rotate: %v", err)
	}
	var rotStatus client.ExitUpstreamStatus
	if err := json.Unmarshal(out.Bytes(), &rotStatus); err != nil {
		t.Fatalf("decode rotate json: %v", err)
	}
	if rotStatus.ActiveProxy == setStatus.ActiveProxy {
		t.Fatalf("expected rotate to switch proxy: before=%q after=%q", setStatus.ActiveProxy, rotStatus.ActiveProxy)
	}

	// 4. clear
	out.Reset()
	if err := runExitUpstreamTo(&out, srv.URL, []string{"clear"}); err != nil {
		t.Fatalf("exit-upstream clear: %v", err)
	}
	if !strings.Contains(out.String(), "disabled") {
		t.Fatalf("expected disabled after clear, got: %s", out.String())
	}
}

func TestWriteStatusOutputIncludesExitUpstream(t *testing.T) {
	var buf bytes.Buffer
	writeStatusOutput(&buf, &client.StatusResponse{
		State:   "Running",
		TUNName: "acktier0",
		ExitUpstream: &client.ExitUpstreamStatus{
			Enabled:        true,
			Mode:           "random",
			ActiveProxy:    "socks5://127.0.0.1:20001",
			ActiveNodeName: "US 03 | Premium",
			PoolSize:       4,
			Sub2ProxyURL:   "http://127.0.0.1:38470/proxies.json?alive=1",
		},
	})
	got := buf.String()
	want := "Exit upstream: random | active=socks5://127.0.0.1:20001 (US 03 | Premium) | pool=4 | sub2proxy=http://127.0.0.1:38470/proxies.json?alive=1"
	if !strings.Contains(got, want) {
		t.Fatalf("status output missing expected exit upstream line:\nwant: %s\ngot:\n%s", want, got)
	}
}
