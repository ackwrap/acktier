package engine

import (
	"errors"
	"io"
	"sync"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/protocol"
)

const (
	maxOutboundBatch      = 64
	maxOutboundBatchBytes = 128 << 10
	maxInboundBatch       = 128
	outboundWireBufSize   = 2048
	pipelineQueueDepth    = 4
)

type outboundFrame struct {
	peer *peerRuntime
	wire []byte
	flow uint64
}

type outboundBatch struct {
	wireBuffers [maxOutboundBatch][outboundWireBufSize]byte
	frames      [maxOutboundBatch]outboundFrame
	count       int
}

var outboundBatchPool = sync.Pool{
	New: func() any { return new(outboundBatch) },
}

type tunWriteBatch struct {
	bufs    [maxInboundBatch][outboundWireBufSize]byte
	packets [maxInboundBatch][]byte
	count   int
	lease   *time.Time
}

var tunWriteBatchPool = sync.Pool{
	New: func() any { return new(tunWriteBatch) },
}

func (e *Engine) tunWriteLoop(writer tun.PacketBatchWriter) {
	defer close(e.tunWriteDone)
	for {
		select {
		case <-e.closedCh:
			return
		case b := <-e.tunWriteCh:
			if b.count > 0 && e.controlUntil.Load() == b.lease && time.Now().Before(*b.lease) {
				_ = writer.WritePacketBatch(b.packets[:b.count], protocol.DataHeaderSize)
			}
			clear(b.packets[:b.count])
			b.count = 0
			b.lease = nil
			tunWriteBatchPool.Put(b)
		}
	}
}

func (e *Engine) tunReadLoop() {
	buf := make([]byte, 65535)
	ready, _ := e.tunDev.(tun.ReadyReader)

	txCh := make(chan *outboundBatch, pipelineQueueDepth)
	txDone := make(chan struct{})
	go func() {
		defer close(txDone)
		var group [maxOutboundBatch][]byte
		for b := range txCh {
			e.dispatchOutboundFrames(b.frames[:b.count], group[:0])
			clear(b.frames[:b.count])
			b.count = 0
			outboundBatchPool.Put(b)
		}
	}()
	defer func() {
		close(txCh)
		<-txDone
	}()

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

		b := outboundBatchPool.Get().(*outboundBatch)
		count, wireBytes := 0, 0
		for reads := 1; ; reads++ {
			if peer, flow := e.routeOutboundPacket(buf[:n]); peer != nil {
				if wire := e.sealOutboundPacket(b.wireBuffers[count][:], peer, buf[:n]); wire != nil {
					b.frames[count] = outboundFrame{peer: peer, wire: wire, flow: flow}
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
		if count == 0 {
			outboundBatchPool.Put(b)
			continue
		}
		b.count = count
		select {
		case txCh <- b:
		case <-e.closedCh:
			clear(b.frames[:count])
			b.count = 0
			outboundBatchPool.Put(b)
			return
		}
	}
}

func (e *Engine) routeOutboundPacket(pkt []byte) (*peerRuntime, uint64) {
	if len(pkt) < 20 || !e.isRunning() || e.handleMagicDNS(pkt) {
		return nil, 0
	}
	parsed, ok := e.pktFilter.ParseAllowedOutbound(pkt)
	if !ok {
		return nil, 0
	}
	peer, viaExit := e.lookupPeerByDstIP(parsed.DstIP)
	if viaExit {
		pktutil.ClampTCPMSS(pkt, e.tunDev.MTU())
		e.exitFlows.RecordOutbound(peer.nodeKey, pkt)
	}
	return peer, tcpFlowHash(parsed)
}

func (e *Engine) dispatchOutboundFrames(frames []outboundFrame, scratch [][]byte) {
	var flows [maxOutboundBatch]uint64
	// Discover groups in first-seen order and keep packet order within a peer.
	// The burst is small and bounded, so no per-peer maps or queues are needed.
	for i, frame := range frames {
		if frame.peer == nil {
			continue
		}
		group := append(scratch, frame.wire)
		flows[0] = frame.flow
		if len(frame.wire) <= protocol.MaxFrameSize {
			for j := i + 1; j < len(frames); j++ {
				next := frames[j]
				if next.peer != frame.peer {
					continue
				}
				if len(next.wire) > protocol.MaxFrameSize {
					break // A single oversized frame must not poison the rest of the group.
				}
				flows[len(group)] = next.flow
				group = append(group, next.wire)
				frames[j] = outboundFrame{}
			}
		}
		e.sendWireBatch(frame.peer, group, flows[:len(group)])
		clear(group)
		frames[i] = outboundFrame{}
	}
}
