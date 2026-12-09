package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"hash/fnv"
	"net"
	"net/netip"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/exitstream"
	"github.com/ackwrap/acktier/internal/daemon/netstack"
	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

func (e *Engine) initExitStream() {
	e.exitStream = exitstream.NewManager(exitstream.Options{
		SendBatch:    e.sendExitStreamBatch,
		AllowFlow:    e.allowExitStreamFlow,
		DialUpstream: e.dialExitStreamUpstream,
	})
}

func (e *Engine) allowExitStreamFlow(peerKey types.PublicKey, meta exitstream.FlowMeta) bool {
	if !e.isRunning() {
		return false
	}
	pr := e.getPeerRuntime(peerKey)
	if pr == nil || !e.isAssignedPeerIP(pr, meta.SrcIP) {
		return false
	}
	if !e.isSelfApprovedDestination(meta.DstIP) || e.gateway.IsForbiddenDestination(meta.DstIP) {
		return false
	}
	return e.gatewayAllowsFlow(meta.SrcIP, meta.SrcPort, meta.DstIP, meta.DstPort, pktutil.ProtoTCP)
}

func (e *Engine) dialExitStreamUpstream(ctx context.Context, meta exitstream.FlowMeta) (net.Conn, error) {
	return e.dialGatewayTCP(ctx, "tcp", netip.AddrPortFrom(meta.DstIP.Unmap(), meta.DstPort).String())
}

func (e *Engine) allowQueuedExitStreamFrame(pr *peerRuntime, raw []byte) bool {
	if pr == nil {
		return false
	}
	f, ok := exitstream.Parse(raw)
	if !ok {
		return false
	}
	if f.Kind == exitstream.KindOpen {
		meta, _, ok := exitstream.DecodeOpenPayload(f.Payload)
		if !ok {
			return false
		}
		return e.pktFilter.AllowsTuple(meta.SrcIP, meta.SrcPort, meta.DstIP, meta.DstPort, pktutil.ProtoTCP)
	}
	return true
}

func routeTagForReturn(ret returnRoute) uint64 {
	if !ret.active() {
		return 0
	}
	h := fnv.New64a()
	if ret.hasMesh() {
		_, _ = h.Write([]byte{ret.meshLen})
		for _, hop := range ret.meshHops[:ret.meshLen] {
			_, _ = h.Write(hop.Target[:])
			_, _ = h.Write([]byte(hop.Proto))
		}
	}
	tag := h.Sum64()
	if tag == 0 {
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], 1)
		tag = 1
	}
	return tag
}

func (e *Engine) handleInboundExitStreamFrame(pr *peerRuntime, peerKey types.PublicKey, raw []byte, reply returnRoute) bool {
	if !exitstream.IsFrame(raw) || e.exitStream == nil {
		return false
	}
	sender := exitstream.BatchSender{
		RouteTag: routeTagForReturn(reply),
		Send: func(frames [][]byte) {
			e.sendExitStreamBatchVia(peerKey, frames, reply)
		},
	}
	return e.exitStream.HandleFrameVia(peerKey, raw, sender, reply.strict)
}

func (e *Engine) sendExitStreamBatch(peerKey types.PublicKey, frames [][]byte) {
	e.sendExitStreamBatchVia(peerKey, frames, returnRoute{})
}

func (e *Engine) sendExitStreamBatchVia(peerKey types.PublicKey, frames [][]byte, ret returnRoute) {
	if len(frames) == 0 || !e.isRunning() {
		return
	}
	pr := e.getPeerRuntime(peerKey)
	if pr == nil {
		return
	}
	if ret.hasDirect() && !e.selector.HasVerifiedEndpoint(peerKey, ret.direct) {
		ret = directReturnRoute(e.returnEndpoint(pr, ret.direct))
	}
	var queuedReply *returnRoute
	if ret.active() {
		queuedReply = &ret
	}

	var (
		dstSlice [maxOutboundBatch][]byte
		wireOut  [maxOutboundBatch][]byte
	)
	for len(frames) > 0 {
		chunk := frames
		if len(chunk) > maxOutboundBatch {
			chunk = chunk[:maxOutboundBatch]
		}
		frames = frames[len(chunk):]

		b := outboundBatchPool.Get().(*outboundBatch)
		sealedCount := 0
		canBatchSeal := len(chunk) >= 4
		if canBatchSeal {
			for i, f := range chunk {
				if len(f)+protocol.DataWireOverhead > outboundWireBufSize {
					canBatchSeal = false
					break
				}
				dstSlice[i] = b.wireBuffers[i][:]
			}
		}
		if canBatchSeal {
			if n, err := e.cryptoMgr.SealPacketBatchInto(peerKey, chunk, dstSlice[:len(chunk)], wireOut[:len(chunk)]); err == nil && n == len(chunk) {
				var totalBytes uint64
				for _, f := range chunk {
					totalBytes += uint64(len(f))
				}
				pr.txBytes.Add(totalBytes)
				sealedCount = n
			}
		}
		if sealedCount == 0 {
			for i, f := range chunk {
				var dst []byte
				if len(f)+protocol.DataWireOverhead <= outboundWireBufSize {
					dst = b.wireBuffers[i][:]
				}
				if wire := e.sealOutboundPacket(dst, pr, f, queuedReply); wire != nil {
					wireOut[sealedCount] = wire
					sealedCount++
				}
			}
		}
		clear(dstSlice[:len(chunk)])
		if sealedCount > 0 {
			e.sendDataBatch(pr, wireOut[:sealedCount], nil, ret)
			clear(wireOut[:sealedCount])
		}
		outboundBatchPool.Put(b)
	}
}

func (e *Engine) handleExitTCPProxyPacket(pkt []byte, parsed pktutil.ParsedPacket, exitPeer *peerRuntime) bool {
	if !e.exitTCPProxy || e.exitStream == nil || exitPeer == nil || parsed.Proto != pktutil.ProtoTCP || parsed.DstPort == 0 {
		return false
	}
	dst := parsed.DstIP.Unmap()
	if !dst.IsValid() || types.IsSpecialNonRoutableAddr(dst) || e.isOverlayAddr(dst) || e.isMagicDNS(dst) {
		return false
	}
	if prev := e.exitTCPProxyPeer.Load(); prev == nil || *prev != exitPeer.nodeKey {
		key := exitPeer.nodeKey
		e.exitTCPProxyPeer.Store(&key)
		if prev != nil {
			e.resetExitTCPProxyGatewayFlows()
		}
	}
	gw := e.getExitTCPProxyGateway()
	if gw == nil {
		return false
	}
	e.exitFlows.RecordOutbound(exitPeer.nodeKey, pkt)
	owned := append([]byte(nil), pkt...)
	return gw.HandlePacket(owned)
}

func (e *Engine) getExitTCPProxyGateway() *netstack.Gateway {
	e.exitTCPProxyGwMu.Lock()
	defer e.exitTCPProxyGwMu.Unlock()
	select {
	case <-e.closedCh:
		return nil
	default:
	}
	if e.exitTCPProxyGw == nil {
		e.exitTCPProxyGw = netstack.NewGateway(netstack.GatewayOptions{
			MTU:           e.tunDev.MTU(),
			DialTCPFlow:   e.dialClientExitStreamFlow,
			IsOverlayAddr: e.isOverlayAddr,
			AllowFlow: func(src netip.Addr, srcPort uint16, dst netip.Addr, dstPort uint16, proto uint8) bool {
				if !e.isRunning() || proto != pktutil.ProtoTCP || e.shouldDirectBypassExitIP(dst) {
					return false
				}
				return e.pktFilter.AllowsTuple(src, srcPort, dst, dstPort, proto)
			},
			SendBack: func(raw []byte) {
				if lease := e.controlUntil.Load(); lease != nil && time.Now().Before(*lease) {
					e.writeLocalIPPacket(raw, lease)
				}
			},
			SendBackBatch: func(raws [][]byte) {
				if lease := e.controlUntil.Load(); lease != nil && time.Now().Before(*lease) {
					e.writeLocalIPPacketBatch(raws, lease)
				}
			},
		})
	}
	return e.exitTCPProxyGw
}

func (e *Engine) dialClientExitStreamFlow(ctx context.Context, src, dst netip.AddrPort) (net.Conn, error) {
	if e.exitStream == nil || !e.isRunning() {
		return nil, net.ErrClosed
	}
	peer, viaExit := e.lookupPeerByDstIP(dst.Addr())
	if !viaExit || peer == nil {
		return nil, errors.New("exitstream: no active exit route for destination")
	}
	return e.exitStream.DialTCP(ctx, peer.nodeKey, exitstream.FlowMeta{
		SrcIP:   src.Addr().Unmap(),
		SrcPort: src.Port(),
		DstIP:   dst.Addr().Unmap(),
		DstPort: dst.Port(),
	})
}

func (e *Engine) revalidateExitStreams() {
	if e.exitStream != nil {
		e.exitStream.RevalidateFlows()
	}
	e.exitTCPProxyGwMu.Lock()
	gw := e.exitTCPProxyGw
	e.exitTCPProxyGwMu.Unlock()
	if gw != nil {
		gw.RevalidateFlows()
	}
}

func (e *Engine) resetExitTCPProxyGatewayFlows() {
	e.exitTCPProxyGwMu.Lock()
	gw := e.exitTCPProxyGw
	e.exitTCPProxyGwMu.Unlock()
	if gw != nil {
		gw.ResetFlows()
	}
}

func (e *Engine) resetExitStreams() {
	e.resetExitTCPProxyGatewayFlows()
	if e.exitStream != nil {
		e.exitStream.ResetAll()
	}
}

func (e *Engine) closeExitTCPProxyGateway() {
	e.exitTCPProxyGwMu.Lock()
	gw := e.exitTCPProxyGw
	e.exitTCPProxyGw = nil
	e.exitTCPProxyGwMu.Unlock()
	if gw != nil {
		_ = gw.Close()
	}
	if e.exitStream != nil {
		e.exitStream.Close()
	}
}
