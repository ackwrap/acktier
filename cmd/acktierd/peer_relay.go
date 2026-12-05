package main

import (
	"context"
	"strings"

	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

func runPeerRelay(apiBase string, args []string) {
	if len(args) < 2 {
		fatalf("usage: acktierd peer-relay <peer> <auto | relay[@proto] [hop2[@proto] ...] [peer@proto]>")
	}
	target := strings.TrimSpace(args[0])
	dc := client.NewDaemonClient(apiBase, nil)
	if len(args) == 2 && !strings.ContainsAny(args[1], ",@") {
		if err := dc.SetPeerRelay(context.Background(), target, args[1]); err != nil {
			fatalf("%v", err)
		}
		return
	}

	var hops []types.PeerRelayHopSpec
	for i, rawArg := range args[1:] {
		for _, token := range strings.Split(rawArg, ",") {
			token = strings.TrimSpace(token)
			if token == "" {
				continue
			}
			peerRef, protoPart, hasProto := strings.Cut(token, "@")
			peerRef = strings.TrimSpace(peerRef)
			if peerRef == "" && hasProto && i == len(args[1:])-1 {
				peerRef = target
			}
			if peerRef == "" {
				fatalf("invalid hop %q; expected <peer>[@<udp|tcp|hy2|anytls>]", token)
			}
			hops = append(hops, types.PeerRelayHopSpec{
				Peer:     peerRef,
				Protocol: types.TransportProto(strings.TrimSpace(protoPart)),
			})
		}
	}
	if len(hops) == 0 {
		fatalf("usage: acktierd peer-relay <peer> <auto | relay[@proto] [hop2[@proto] ...] [peer@proto]>")
	}
	if err := dc.SetPeerRelayPath(context.Background(), target, hops[0].Peer, hops); err != nil {
		fatalf("%v", err)
	}
}
