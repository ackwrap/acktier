package main

import (
	"context"
	"fmt"
	"strconv"

	"github.com/ackwrap/acktier/pkg/client"
)

func runICMPSimulation(apiBase string, args []string) {
	const usage = "usage: acktierd icmp-simulation [off | on <min-ms> <max-ms>]"
	ctx := context.Background()
	dc := client.NewDaemonClient(apiBase, nil)
	st, err := dc.Status(ctx)
	if err != nil {
		fatalf("%v", err)
	}
	cfg := st.ICMPSimulation
	if cfg.Validate() != nil {
		fatalf("the running daemon does not support ICMP simulation")
	}
	switch {
	case len(args) == 0:
	case len(args) == 1 && args[0] == "off":
		cfg.Enabled = false
	case len(args) == 3 && args[0] == "on":
		low, errMin := strconv.Atoi(args[1])
		high, errMax := strconv.Atoi(args[2])
		if errMin != nil || errMax != nil {
			fatalf("%s", usage)
		}
		cfg.Enabled, cfg.MinMS, cfg.MaxMS = true, low, high
	default:
		fatalf("%s", usage)
	}
	if len(args) > 0 {
		if err := dc.SetICMPSimulation(ctx, cfg); err != nil {
			fatalf("%v", err)
		}
	}
	mode := "off"
	if cfg.Enabled {
		mode = "on"
	}
	fmt.Printf("System ping simulation for public IPs via the exit node: %s (%d–%d ms)\n", mode, cfg.MinMS, cfg.MaxMS)
}
