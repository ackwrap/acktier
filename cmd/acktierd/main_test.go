package main

import (
	"bytes"
	"strings"
	"testing"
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
