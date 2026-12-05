package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

func runPeerTransport(apiBase string, args []string) {
	const usage = "usage: acktierd transport [<peer> <auto|direct|udp|tcp|hy2|anytls>]"
	ctx := context.Background()
	dc := client.NewDaemonClient(apiBase, nil)
	switch len(args) {
	case 0:
		status, err := dc.Status(ctx)
		if err != nil {
			fatalf("%v", err)
		}
		for _, peer := range status.Peers {
			if peer.PeerTransport == "" {
				fatalf("the running daemon does not support per-link transport selection")
			}
			fmt.Printf("%s\t%s\n", peer.Name, peer.PeerTransport)
		}
	case 2:
		proto := types.TransportProto(strings.ToLower(strings.TrimSpace(args[1])))
		if proto != "auto" && proto != "direct" && !proto.Valid() {
			fatalf("%s", usage)
		}
		if err := dc.SetPeerTransport(ctx, args[0], proto); err != nil {
			fatalf("%v", err)
		}
		switch proto {
		case "auto":
			fmt.Printf("Link to %s set to auto\n", args[0])
		case "direct":
			fmt.Printf("Link to %s set to direct only\n", args[0])
		default:
			fmt.Printf("Link to %s locked to %s\n", args[0], proto)
		}
	default:
		fatalf("%s", usage)
	}
}
