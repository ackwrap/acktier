package main

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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
		{name: "owner subcommand", args: []string{"owner", "init", "--dir", "./owner"}, wantKind: dispatchSubcommand, wantCmd: "owner", wantRest: []string{"init", "--dir", "./owner"}},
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
	for _, want := range []string{"acktierd [daemon]", "acktierd up", "acktierd owner", "-owner-trust", "-tun"} {
		if !strings.Contains(out, want) {
			t.Fatalf("usage missing %q:\n%s", want, out)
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
