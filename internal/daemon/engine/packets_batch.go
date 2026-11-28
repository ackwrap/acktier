package engine

import (
	"errors"
	"io"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/protocol"
)

const (
	maxOutboundBatch      = 32
	maxOutboundBatchBytes = 48 << 10
	outboundWireBufSize   = 2048
)

type outboundFrame struct {
	peer *peerRuntime
	wire []byte
}

func (e *Engine) tunReadLoop() {
	buf := make([]byte, 65535)
	ready, _ := e.tunDev.(tun.ReadyReader)
	var wireBuffers [maxOutboundBatch][outboundWireBufSize]byte
	var frames [maxOutboundBatch]outboundFrame
	var group [maxOutboundBatch][]byte
	for {
		n, err := e.tunDev.ReadPacket(buf)
		if err != nil {
			select {
			case <-e.closedCh:
				return
			default:
			}
			if errors.Is(err, io.EOF) {
				return
			}
			continue
		}

		count, wireBytes := 0, 0
		for reads := 1; ; reads++ {
			if peer := e.routeOutboundPacket(buf[:n]); peer != nil {
				if wire := e.sealOutboundPacket(wireBuffers[count][:], peer, buf[:n]); wire != nil {
					frames[count] = outboundFrame{peer: peer, wire: wire}
					count++
					wireBytes += len(wire) + 2
				}
			}
			if ready == nil || reads == maxOutboundBatch || wireBytes >= maxOutboundBatchBytes {
				break
			}
			n, err = ready.TryReadPacket(buf)
			if err != nil || n == 0 {
				break
			}
		}
		e.dispatchOutboundFrames(frames[:count], group[:0])
	}
}

func (e *Engine) routeOutboundPacket(pkt []byte) *peerRuntime {
	if len(pkt) < 20 || !e.isRunning() || e.handleMagicDNS(pkt) || !e.pktFilter.AllowOutbound(pkt) {
		return nil
	}
	dst, ok := tun.ExtractDstIP(pkt)
	if !ok {
		return nil
	}
	peer, viaExit := e.lookupPeerByDstIP(dst)
	if viaExit {
		pktutil.ClampTCPMSS(pkt, e.tunDev.MTU())
		e.exitFlows.RecordOutbound(peer.nodeKey, pkt)
	}
	return peer
}

func (e *Engine) dispatchOutboundFrames(frames []outboundFrame, scratch [][]byte) {
	// Discover groups in first-seen order and keep packet order within a peer.
	// The burst is small and bounded, so no per-peer maps or queues are needed.
	for i, frame := range frames {
		if frame.peer == nil {
			continue
		}
		group := append(scratch, frame.wire)
		if len(frame.wire) <= protocol.MaxFrameSize {
			for j := i + 1; j < len(frames); j++ {
				next := frames[j]
				if next.peer != frame.peer {
					continue
				}
				if len(next.wire) > protocol.MaxFrameSize {
					break // A single oversized frame must not poison the rest of the group.
				}
				group = append(group, next.wire)
				frames[j] = outboundFrame{}
			}
		}
		e.sendWireBatch(frame.peer, group)
		clear(group)
		frames[i] = outboundFrame{}
	}
}
