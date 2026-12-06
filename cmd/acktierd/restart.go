package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/service"
	"github.com/ackwrap/acktier/pkg/client"
)

func runRestart(apiBase string, args []string) {
	fs := flag.NewFlagSet("restart", flag.ExitOnError)
	api := fs.String("api", apiBase, "Local daemon endpoint")
	expected := fs.String("instance", "", "Require this running daemon instance")
	state := fs.String("state", "", "Enrolled local profile for service control")
	options := fs.String("desktop-options", "", "Validated desktop settings to apply on restart")
	_ = fs.Parse(args)
	if fs.NArg() != 0 {
		fatalf("unexpected restart arguments")
	}
	paths := []string{*state}
	if *state == "" {
		paths = nil
		if dir, err := os.UserConfigDir(); err == nil {
			paths = append(paths, filepath.Join(dir, "acktier", "acktierd-state.json"))
		}
		paths = append(paths, service.DefaultServiceStatePath())
	}
	var saved struct {
		Token string `json:"localApiToken"`
	}
	for _, p := range paths {
		if raw, err := os.ReadFile(p); err == nil && json.Unmarshal(raw, &saved) == nil && saved.Token != "" {
			break
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	if err := client.NewDaemonClient(*api, nil).Restart(ctx, *expected, *options, saved.Token); err != nil {
		fatalf("%v", err)
	}
	fmt.Println("AckTier daemon restarted.")
}
