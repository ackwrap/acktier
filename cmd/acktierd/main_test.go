package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestClassifyCommand(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantKind dispatchKind
		wantCmd  string
		wantRest []string
	}{
		{name: "bare daemon", args: nil, wantKind: dispatchDaemon},
		{name: "daemon flags directly", args: []string{"-tun", "memory", "-upnp=false"}, wantKind: dispatchDaemon, wantRest: []string{"-tun", "memory", "-upnp=false"}},
		{name: "explicit daemon subcommand", args: []string{"daemon", "-tun", "os"}, wantKind: dispatchDaemon, wantRest: []string{"-tun", "os"}},
		{name: "explicit run alias", args: []string{"run", "-tun", "os"}, wantKind: dispatchDaemon, wantRest: []string{"-tun", "os"}},
		{name: "short help", args: []string{"-h"}, wantKind: dispatchHelp},
		{name: "long help", args: []string{"--help"}, wantKind: dispatchHelp},
		{name: "help subcommand", args: []string{"help"}, wantKind: dispatchHelp},
		{name: "up subcommand", args: []string{"up", "--server", "https://example.com:15662"}, wantKind: dispatchSubcommand, wantCmd: "up", wantRest: []string{"--server", "https://example.com:15662"}},
		{name: "status subcommand", args: []string{"status", "--json"}, wantKind: dispatchSubcommand, wantCmd: "status", wantRest: []string{"--json"}},
		{name: "service subcommand", args: []string{"service", "status", "--json"}, wantKind: dispatchSubcommand, wantCmd: "service", wantRest: []string{"status", "--json"}},
		{name: "trusted-node subcommand", args: []string{"trusted-node", "pair", "--dir", "./trusted"}, wantKind: dispatchSubcommand, wantCmd: "trusted-node", wantRest: []string{"pair", "--dir", "./trusted"}},
		{name: "removed offline Owner subcommand", args: []string{"owner", "init"}, wantKind: dispatchUnknown, wantCmd: "owner", wantRest: []string{"init"}},
		{name: "unknown subcommand", args: []string{"bogus"}, wantKind: dispatchUnknown, wantCmd: "bogus"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotKind, gotCmd, gotRest := classifyCommand(tc.args)
			if gotKind != tc.wantKind || gotCmd != tc.wantCmd || len(gotRest) != len(tc.wantRest) {
				t.Fatalf("classifyCommand(%v) = (%v, %q, %v), want (%v, %q, %v)",
					tc.args, gotKind, gotCmd, gotRest, tc.wantKind, tc.wantCmd, tc.wantRest)
			}
			for i := range gotRest {
				if gotRest[i] != tc.wantRest[i] {
					t.Fatalf("rest[%d] = %q, want %q", i, gotRest[i], tc.wantRest[i])
				}
			}
		})
	}
}

func TestDaemonFlagSetAndUsage(t *testing.T) {
	fs, opts := newDaemonFlagSet()
	if err := fs.Parse([]string{"-tun", "memory", "-upnp=false", "-lan-discovery=false", "-state", "/tmp/node.json"}); err != nil {
		t.Fatalf("parse daemon flags: %v", err)
	}
	if opts.tunMode != "memory" || opts.enableUPnP || opts.enableLANDis || opts.statePath != "/tmp/node.json" {
		t.Fatalf("unexpected parsed options: %+v", opts)
	}

	var buf bytes.Buffer
	printUsage(&buf)
	out := buf.String()
	for _, want := range []string{"acktierd [daemon]", "acktierd up", "acktierd trusted-node", "--tenant", "-hostname", "-tun"} {
		if !strings.Contains(out, want) {
			t.Fatalf("usage missing %q:\n%s", want, out)
		}
	}
	for _, forbidden := range []string{"trust-import", "-owner-trust"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("usage should not advertise legacy %q:\n%s", forbidden, out)
		}
	}
}

func TestAutoUpLoopRetriesTransientErrorsAndHonorsCancel(t *testing.T) {
	var attempts atomic.Int32
	autoUpLoop(
		context.Background(),
		time.Second,
		5*time.Millisecond,
		20*time.Millisecond,
		nil,
		func(ctx context.Context) (*types.NetMap, error) {
			if attempts.Add(1) < 3 {
				return nil, errors.New("server returned HTTP 503")
			}
			nm := &types.NetMap{}
			nm.Self.IPv4 = netip.MustParseAddr("10.77.77.2")
			return nm, nil
		},
	)
	if got := attempts.Load(); got != 3 {
		t.Fatalf("attempts = %d, want 3", got)
	}

	// Verify context cancellation terminates retry loop promptly.
	ctx, cancel := context.WithCancel(context.Background())
	var cancelAttempts atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		autoUpLoop(
			ctx,
			time.Second,
			5*time.Millisecond,
			50*time.Millisecond,
			nil,
			func(ctx context.Context) (*types.NetMap, error) {
				if cancelAttempts.Add(1) >= 2 {
					cancel()
				}
				return nil, errors.New("server unavailable")
			},
		)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("autoUpLoop did not exit after context cancellation")
	}
	if cancelAttempts.Load() < 2 {
		t.Fatalf("expected at least 2 attempts before cancel, got %d", cancelAttempts.Load())
	}
}

func TestManualDownCancelsAutoUpRetryAndInFlightAttempt(t *testing.T) {
	const token = "lapi_test_secret_token"

	t.Run("cancels backoff retry only when authorized", func(t *testing.T) {
		autoCtx, cancelAutoUp := context.WithCancel(context.Background())
		defer cancelAutoUp()
		autoDone := make(chan struct{})
		firstFailed := make(chan struct{}, 1)
		var attempts atomic.Int32

		go func() {
			defer close(autoDone)
			autoUpLoop(
				autoCtx,
				time.Second,
				40*time.Millisecond,
				100*time.Millisecond,
				nil,
				func(ctx context.Context) (*types.NetMap, error) {
					if attempts.Add(1) == 1 {
						select {
						case firstFailed <- struct{}{}:
						default:
						}
					}
					return nil, errors.New("HTTP 503")
				},
			)
		}()

		<-firstFailed

		var downCalled atomic.Bool
		handler := wrapLocalAPIHandler(
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer "+token {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				downCalled.Store(true)
				w.WriteHeader(http.StatusOK)
			}),
			token,
			func(waitCtx context.Context) {
				cancelAutoUp()
				select {
				case <-autoDone:
				case <-waitCtx.Done():
				}
			},
		)

		// Unauthorized down must NOT cancel auto-up.
		reqBad := httptest.NewRequest(http.MethodPost, "/local/v1/down", nil)
		recBad := httptest.NewRecorder()
		handler.ServeHTTP(recBad, reqBad)
		if recBad.Code != http.StatusUnauthorized || autoCtx.Err() != nil {
			t.Fatalf("unauthorized down should not cancel auto-up (status=%d, err=%v)", recBad.Code, autoCtx.Err())
		}

		// Authorized down must cancel auto-up and stop all subsequent retries.
		reqOK := httptest.NewRequest(http.MethodPost, "/local/v1/down", nil)
		reqOK.Header.Set("Authorization", "Bearer "+token)
		recOK := httptest.NewRecorder()
		handler.ServeHTTP(recOK, reqOK)
		if recOK.Code != http.StatusOK || !downCalled.Load() {
			t.Fatalf("expected authorized down to succeed, status=%d downCalled=%v", recOK.Code, downCalled.Load())
		}
		afterDown := attempts.Load()
		time.Sleep(120 * time.Millisecond)
		if got := attempts.Load(); got != afterDown {
			t.Fatalf("auto-up continued retrying after manual down: before=%d after=%d", afterDown, got)
		}
	})

	t.Run("aborts in-flight registration before down handler runs", func(t *testing.T) {
		autoCtx, cancelAutoUp := context.WithCancel(context.Background())
		defer cancelAutoUp()
		autoDone := make(chan struct{})
		inFlight := make(chan struct{})
		var attemptExited atomic.Bool

		go func() {
			defer close(autoDone)
			autoUpLoop(
				autoCtx,
				5*time.Second,
				20*time.Millisecond,
				100*time.Millisecond,
				nil,
				func(ctx context.Context) (*types.NetMap, error) {
					close(inFlight)
					<-ctx.Done()
					attemptExited.Store(true)
					return nil, ctx.Err()
				},
			)
		}()

		<-inFlight

		var sawExitedBeforeDown atomic.Bool
		handler := wrapLocalAPIHandler(
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sawExitedBeforeDown.Store(attemptExited.Load())
				w.WriteHeader(http.StatusOK)
			}),
			token,
			func(waitCtx context.Context) {
				cancelAutoUp()
				select {
				case <-autoDone:
				case <-waitCtx.Done():
				}
			},
		)

		req := httptest.NewRequest(http.MethodPost, "/local/v1/down", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !sawExitedBeforeDown.Load() {
			t.Fatalf("expected in-flight auto-up attempt to abort before down handler ran (status=%d exited=%v)", rec.Code, sawExitedBeforeDown.Load())
		}
	})
}

func TestAdminCommonFlagsTenantAndEnv(t *testing.T) {
	t.Run("defaults to ACKTIER_TENANT env var", func(t *testing.T) {
		t.Setenv("ACKTIER_TENANT", "env-tenant")
		fs := flag.NewFlagSet("key create", flag.ContinueOnError)
		common := bindAdminCommonFlags(fs)
		if err := fs.Parse([]string{"--server", "http://127.0.0.1:8080", "--admin-token", "tok"}); err != nil {
			t.Fatalf("parse flags: %v", err)
		}
		if *common.tenant != "env-tenant" {
			t.Fatalf("tenant = %q, want %q", *common.tenant, "env-tenant")
		}
	})

	t.Run("--tenant overrides ACKTIER_TENANT and sets X-AckTier-Tenant-ID", func(t *testing.T) {
		t.Setenv("ACKTIER_TENANT", "env-tenant")
		var gotTenant string
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotTenant = r.Header.Get(client.AdminTenantIDHeader)
			_ = json.NewEncoder(w).Encode([]types.PeerNode{})
		}))
		defer ts.Close()

		fs := flag.NewFlagSet("route approve", flag.ContinueOnError)
		common := bindAdminCommonFlags(fs)
		if err := fs.Parse([]string{"--server", ts.URL, "--admin-token", "tok", "--tenant", "acme"}); err != nil {
			t.Fatalf("parse flags: %v", err)
		}
		ac := buildAdminClient(*common.serverURL, *common.token, *common.tlsCA, *common.tenant, *common.insecureHTTP)
		if ac.Tenant() != "acme" {
			t.Fatalf("ac.Tenant() = %q, want %q", ac.Tenant(), "acme")
		}
		if _, err := ac.ListNodes(context.Background()); err != nil {
			t.Fatalf("ListNodes failed: %v", err)
		}
		if gotTenant != "acme" {
			t.Fatalf("received %s = %q, want %q", client.AdminTenantIDHeader, gotTenant, "acme")
		}
	})

	t.Run("empty tenant omits X-AckTier-Tenant-ID", func(t *testing.T) {
		t.Setenv("ACKTIER_TENANT", "")
		var hasTenantHeader bool
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, hasTenantHeader = r.Header[http.CanonicalHeaderKey(client.AdminTenantIDHeader)]
			_ = json.NewEncoder(w).Encode([]types.PeerNode{})
		}))
		defer ts.Close()

		fs := flag.NewFlagSet("acl set", flag.ContinueOnError)
		common := bindAdminCommonFlags(fs)
		if err := fs.Parse([]string{"--server", ts.URL, "--admin-token", "tok"}); err != nil {
			t.Fatalf("parse flags: %v", err)
		}
		ac := buildAdminClient(*common.serverURL, *common.token, *common.tlsCA, *common.tenant, *common.insecureHTTP)
		if _, err := ac.ListNodes(context.Background()); err != nil {
			t.Fatalf("ListNodes failed: %v", err)
		}
		if hasTenantHeader {
			t.Fatalf("expected %s header to be omitted when tenant is empty", client.AdminTenantIDHeader)
		}
	})
}

func TestWriteStatusOutputSelfExitConflict(t *testing.T) {
	var buf bytes.Buffer
	writeStatusOutput(&buf, &client.StatusResponse{
		State:               "Running",
		TUNName:             "acktier0",
		SelfIsExitNode:      true,
		ExitConflictCleared: "exit-gw",
	})
	out := buf.String()
	for _, want := range []string{
		"Self exit node: active (cannot use another global exit node)",
		"Exit conflict: cleared previous global exit node exit-gw because this device is approved as an exit node",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("writeStatusOutput missing %q:\n%s", want, out)
		}
	}
}
