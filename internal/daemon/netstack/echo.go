package netstack

import (
	"context"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
)

const echoTimeout = 2 * time.Second

func (g *Gateway) forwardEcho(s *gatewayStack, pkt pktutil.ParsedPacket) {
	if g.opts.SendBack == nil {
		return
	}
	select {
	case g.probes <- struct{}{}:
	default:
		return
	}
	key := flowTuple{src: pkt.SrcIP, dst: pkt.DstIP, srcPort: pkt.ICMPID, dstPort: pkt.ICMPSeq, proto: pkt.Proto}
	flow := g.startFlow(s, key)
	if flow == nil {
		<-g.probes
		return
	}
	// The decrypted receive buffer belongs to the caller.
	pkt.Payload = append([]byte(nil), pkt.Payload...)
	go func() {
		defer func() { <-g.probes }()
		defer g.finishFlow(s, key, flow, false)
		ctx, cancel := context.WithTimeout(flow.ctx, echoTimeout)
		defer cancel()
		if probeEcho(ctx, pkt.DstIP, pkt.Payload, g.opts.Underlay) && ctx.Err() == nil {
			reply, _ := pktutil.BuildICMPEchoReply(pkt)
			g.opts.SendBack(reply)
		}
	}()
}
