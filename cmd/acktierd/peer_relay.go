package main

import (
	"context"

	"github.com/ackwrap/acktier/pkg/client"
)

func runPeerRelay(apiBase string, args []string) {
	if len(args) != 2 {
		fatalf("usage: acktierd peer-relay <peer> <relay|auto>")
	}
	dc := client.NewDaemonClient(apiBase, nil)
	if err := dc.SetPeerRelay(context.Background(), args[0], args[1]); err != nil {
		fatalf("%v", err)
	}
}
