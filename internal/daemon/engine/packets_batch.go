package engine

import (
	"errors"
	"io"
	"net/netip"
	"sync"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/protocol"
)

type outboundBatchCache struct {
	lastDstIP   netip.Addr
	lastPeer    *peerRuntime
	lastViaExit bool
	lastMTUPeer *peerRuntime
	lastMTU     int
}

const (
	maxOutboundBatch      = 64
	maxOutboundBatchBytes = 128 << 10
	maxInboundBatch       = 128
	outboundWireBufSize   = 2048
	pipelineQueueDepth    = 4
)

type outboundFrame struct {
	peer  *peerRuntime
	wire  []byte
	flow  uint64
	reply returnRoute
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

// writeLocalIPPacket delivers a single verified inbound IP packet in strict FIFO
// order with any queued async TUN batches so single-packet deliveries can never
// jump ahead of earlier packets in tunWriteCh and trigger TCP reordering.
func (e *Engine) writeLocalIPPacket(plainIP []byte, lease *time.Time) {
	if e.tunWriteCh == nil {
		_ = e.tunDev.WritePacket(plainIP)
		return
	}
	b := tunWriteBatchPool.Get().(*tunWriteBatch)
	if len(plainIP) <= outboundWireBufSize-protocol.DataHeaderSize {
		end := protocol.DataHeaderSize + len(plainIP)
		copy(b.bufs[0][protocol.DataHeaderSize:end], plainIP)
		b.packets[0] = b.bufs[0][:end:end]
	} else {
		owned := make([]byte, protocol.DataHeaderSize+len(plainIP))
		copy(owned[protocol.DataHeaderSize:], plainIP)
		b.packets[0] = owned
	}
	b.count = 1
	b.lease = lease
	select {
	case e.tunWriteCh <- b:
	case <-e.closedCh:
		b.packets[0] = nil
		b.count = 0
		b.lease = nil
		tunWriteBatchPool.Put(b)
	}
}

func (e *Engine) writeLocalIPPacketBatch(plainPkts [][]byte, lease *time.Time) {
	if len(plainPkts) == 0 {
		return
	}
	if len(plainPkts) == 1 {
		e.writeLocalIPPacket(plainPkts[0], lease)
		return
	}
	if e.tunWriteCh == nil {
		if writer, ok := e.tunDev.(tun.PacketBatchWriter); ok && tun.AcceptsBorrowedPackets(e.tunDev) {
			for len(plainPkts) > 0 {
				chunk := plainPkts
				if len(chunk) > maxInboundBatch {
					chunk = chunk[:maxInboundBatch]
				}
				plainPkts = plainPkts[len(chunk):]
				b := tunWriteBatchPool.Get().(*tunWriteBatch)
				for i, plainIP := range chunk {
					if len(plainIP) <= outboundWireBufSize-protocol.DataHeaderSize {
						end := protocol.DataHeaderSize + len(plainIP)
						copy(b.bufs[i][protocol.DataHeaderSize:end], plainIP)
						b.packets[i] = b.bufs[i][:end:end]
					} else {
						owned := make([]byte, protocol.DataHeaderSize+len(plainIP))
						copy(owned[protocol.DataHeaderSize:], plainIP)
						b.packets[i] = owned
					}
				}
				b.count = len(chunk)
				if e.controlUntil.Load() == lease && time.Now().Before(*lease) {
					_ = writer.WritePacketBatch(b.packets[:b.count], protocol.DataHeaderSize)
				}
				clear(b.packets[:b.count])
				b.count = 0
				tunWriteBatchPool.Put(b)
			}
			return
		}
		for _, pkt := range plainPkts {
			_ = e.tunDev.WritePacket(pkt)
		}
		return
	}
	for len(plainPkts) > 0 {
		chunk := plainPkts
		if len(chunk) > maxInboundBatch {
			chunk = chunk[:maxInboundBatch]
		}
		plainPkts = plainPkts[len(chunk):]
		b := tunWriteBatchPool.Get().(*tunWriteBatch)
		for i, plainIP := range chunk {
			if len(plainIP) <= outboundWireBufSize-protocol.DataHeaderSize {
				end := protocol.DataHeaderSize + len(plainIP)
				copy(b.bufs[i][protocol.DataHeaderSize:end], plainIP)
				b.packets[i] = b.bufs[i][:end:end]
			} else {
				owned := make([]byte, protocol.DataHeaderSize+len(plainIP))
				copy(owned[protocol.DataHeaderSize:], plainIP)
				b.packets[i] = owned
			}
		}
		b.count = len(chunk)
		b.lease = lease
		select {
		case e.tunWriteCh <- b:
		case <-e.closedCh:
			clear(b.packets[:b.count])
			b.count = 0
			b.lease = nil
			tunWriteBatchPool.Put(b)
			return
		}
	}
}

func (e *Engine) tunReadLoop() {
	buf := make([]byte, 65535)
	ready, _ := e.tunDev.(tun.ReadyReader)
	batchReady, _ := e.tunDev.(tun.BatchReadyReader)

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

	var plainBufs [maxOutboundBatch][outboundWireBufSize]byte
	var readDsts [maxOutboundBatch][]byte
	var readSizes [maxOutboundBatch]int
	for i := range readDsts {
		readDsts[i] = plainBufs[i][:]
	}
	var plainSlice [maxOutboundBatch][]byte
	var dstSlice [maxOutboundBatch][]byte
	var wireOut [maxOutboundBatch][]byte
	var peers [maxOutboundBatch]*peerRuntime
	var flows [maxOutboundBatch]uint64
	var replies [maxOutboundBatch]returnRoute
	smallRead := e.tunDev.MTU() <= outboundWireBufSize-64

	for {
		var firstPkt []byte
		if smallRead {
			n, err := e.tunDev.ReadPacket(plainBufs[0][:])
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
			firstPkt = plainBufs[0][:n]
		} else {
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
			firstPkt = buf[:n]
		}

		b := outboundBatchPool.Get().(*outboundBatch)
		var txCache outboundBatchCache
		if smallRead {
			// Collect the burst directly into plainBufs so same-peer bursts >= 16
			// can be encrypted in parallel across CPU cores with zero extra copy.
			count, wireBytes := 0, 0
			samePeer := true
			var firstPeer *peerRuntime
			if batchReady != nil {
				readSizes[0] = len(firstPkt)
				extra, _ := batchReady.TryReadPacketBatch(readDsts[1:], readSizes[1:])
				total := 1 + extra
				for idx := 0; idx < total; idx++ {
					pkt := plainBufs[idx][:readSizes[idx]]
					if peer, flow, reply := e.routeOutboundPacketCached(pkt, &txCache); peer != nil {
						if count == 0 {
							firstPeer = peer
						} else if peer != firstPeer {
							samePeer = false
						}
						peers[count] = peer
						flows[count] = flow
						replies[count] = reply
						plainSlice[count] = pkt
						dstSlice[count] = b.wireBuffers[count][:]
						count++
					}
				}
			} else {
				pkt := firstPkt
				for reads := 1; ; reads++ {
					if peer, flow, reply := e.routeOutboundPacketCached(pkt, &txCache); peer != nil {
						if count == 0 {
							firstPeer = peer
						} else if peer != firstPeer {
							samePeer = false
						}
						peers[count] = peer
						flows[count] = flow
						replies[count] = reply
						plainSlice[count] = pkt
						dstSlice[count] = b.wireBuffers[count][:]
						count++
						wireBytes += len(pkt) + protocol.DataWireOverhead + 2
					}
					if ready == nil || reads == maxOutboundBatch || count == maxOutboundBatch || wireBytes >= maxOutboundBatchBytes {
						break
					}
					n, err := ready.TryReadPacket(plainBufs[count][:])
					if err != nil || n == 0 {
						break
					}
					pkt = plainBufs[count][:n]
				}
			}
			if count == 0 {
				outboundBatchPool.Put(b)
				continue
			}
			sealedCount := 0
			if samePeer && count >= 4 {
				if n, err := e.cryptoMgr.SealPacketBatchInto(firstPeer.nodeKey, plainSlice[:count], dstSlice[:count], wireOut[:count]); err == nil && n == count {
					var totalBytes uint64
					for i := range count {
						totalBytes += uint64(len(plainSlice[i]))
						b.frames[i] = outboundFrame{peer: firstPeer, wire: wireOut[i], flow: flows[i], reply: replies[i]}
					}
					firstPeer.txBytes.Add(totalBytes)
					sealedCount = count
				}
			}
			if sealedCount == 0 {
				for i := range count {
					if wire := e.sealOutboundPacket(b.wireBuffers[sealedCount][:], peers[i], plainSlice[i], nil); wire != nil {
						b.frames[sealedCount] = outboundFrame{peer: peers[i], wire: wire, flow: flows[i], reply: replies[i]}
						sealedCount++
					}
				}
			}
			clear(peers[:count])
			clear(replies[:count])
			clear(plainSlice[:count])
			clear(dstSlice[:count])
			clear(wireOut[:count])
			if sealedCount == 0 {
				outboundBatchPool.Put(b)
				continue
			}
			b.count = sealedCount
		} else {
			count, wireBytes := 0, 0
			pkt := firstPkt
			for reads := 1; ; reads++ {
				if peer, flow, reply := e.routeOutboundPacketCached(pkt, &txCache); peer != nil {
					if wire := e.sealOutboundPacket(b.wireBuffers[count][:], peer, pkt, nil); wire != nil {
						b.frames[count] = outboundFrame{peer: peer, wire: wire, flow: flow, reply: reply}
						count++
						wireBytes += len(wire) + 2
					}
				}
				if ready == nil || reads == maxOutboundBatch || wireBytes >= maxOutboundBatchBytes {
					break
				}
				n, err := ready.TryReadPacket(buf)
				if err != nil || n == 0 {
					break
				}
				pkt = buf[:n]
			}
			if count == 0 {
				outboundBatchPool.Put(b)
				continue
			}
			b.count = count
		}
		select {
		case txCh <- b:
		case <-e.closedCh:
			clear(b.frames[:b.count])
			b.count = 0
			outboundBatchPool.Put(b)
			return
		}
	}
}

func (e *Engine) routeOutboundPacket(pkt []byte) (*peerRuntime, uint64) {
	peer, flow, _ := e.routeOutboundPacketCached(pkt, nil)
	return peer, flow
}

func (e *Engine) routeOutboundPacketCached(pkt []byte, cache *outboundBatchCache) (*peerRuntime, uint64, returnRoute) {
	if len(pkt) < 20 || !e.isRunning() || e.handleMagicDNS(pkt) {
		return nil, 0, returnRoute{}
	}
	parsed, ok := e.pktFilter.ParseAllowedOutbound(pkt)
	if !ok {
		return nil, 0, returnRoute{}
	}
	var (
		peer    *peerRuntime
		viaExit bool
	)
	useCache := cache != nil && cache.lastDstIP == parsed.DstIP && cache.lastPeer != nil &&
		!(parsed.Proto == pktutil.ProtoUDP && parsed.DstPort == 53)
	if useCache {
		peer = cache.lastPeer
		viaExit = cache.lastViaExit
	} else {
		peer, viaExit = e.lookupPeerByDstIP(parsed.DstIP)
	}
	if viaExit && e.handleDirectBypassExitPacket(pkt, parsed) {
		return nil, 0, returnRoute{}
	}
	if viaExit && e.handleExitTCPProxyPacket(pkt, parsed, peer) {
		return nil, 0, returnRoute{}
	}
	if !useCache && cache != nil && peer != nil {
		cache.lastDstIP = parsed.DstIP
		cache.lastPeer = peer
		cache.lastViaExit = viaExit
	}
	if peer == nil {
		return nil, 0, returnRoute{}
	}
	reply := e.returnPaths.outbound(peer, parsed)
	if !e.pinnedPeerRelay(peer.nodeKey).IsZero() {
		reply = returnRoute{}
	}
	isSYN := parsed.Proto == pktutil.ProtoTCP && parsed.TCPFlags&pktutil.TCPFlagSYN != 0
	if isSYN || len(pkt) > tun.MinPathMTU {
		var effMTU int
		if reply.hasDirect() {
			ep := e.returnEndpoint(peer, reply.direct)
			effMTU = e.pathMTUForDecision(peer, pathDecisionDirect, ep, e.tunDev.MTU())
		} else if cache != nil && cache.lastMTUPeer == peer {
			effMTU = cache.lastMTU
		} else {
			effMTU = e.effectivePeerMTU(peer)
			if cache != nil {
				cache.lastMTUPeer = peer
				cache.lastMTU = effMTU
			}
		}
		if isSYN {
			pktutil.ClampTCPMSS(pkt, effMTU)
		}
		if len(pkt) > effMTU {
			if ptb := pktutil.BuildPacketTooBig(pkt, effMTU); len(ptb) > 0 {
				_ = e.tunDev.WritePacket(ptb)
			}
			return nil, 0, returnRoute{}
		}
	}
	if viaExit {
		e.exitFlows.RecordOutbound(peer.nodeKey, pkt)
	}
	return peer, tcpFlowHash(parsed), reply
}

// sendPlainPacketBatchToOverlay batch-encrypts and flushes a burst of reply L3
// packets from the userspace or kernel exit/subnet gateway so stream transports
// (especially AnyTLS and TCP) coalesce the entire burst into one write/flush.
func (e *Engine) sendPlainPacketBatchToOverlay(plainPkts [][]byte) {
	if len(plainPkts) == 0 || !e.isRunning() {
		return
	}
	if len(plainPkts) == 1 {
		e.sendPlainPacketToOverlay(plainPkts[0])
		return
	}

	var (
		plainSlice [maxOutboundBatch][]byte
		dstSlice   [maxOutboundBatch][]byte
		wireOut    [maxOutboundBatch][]byte
		peers      [maxOutboundBatch]*peerRuntime
		flows      [maxOutboundBatch]uint64
		replies    [maxOutboundBatch]returnRoute
		group      [maxOutboundBatch][]byte
		lastDstIP  netip.Addr
		lastPeer   *peerRuntime
		hasLast    bool
	)

	for len(plainPkts) > 0 {
		chunk := plainPkts
		if len(chunk) > maxOutboundBatch {
			chunk = chunk[:maxOutboundBatch]
		}
		plainPkts = plainPkts[len(chunk):]

		b := outboundBatchPool.Get().(*outboundBatch)
		count := 0
		samePeer := true
		var firstPeer *peerRuntime

		for _, plainPkt := range chunk {
			dstIP, ok := tun.ExtractDstIP(plainPkt)
			if !ok {
				continue
			}
			var pr *peerRuntime
			if hasLast && dstIP == lastDstIP {
				pr = lastPeer
			} else {
				e.mu.RLock()
				pr = e.peersByIP[dstIP]
				e.mu.RUnlock()
				lastDstIP = dstIP
				lastPeer = pr
				hasLast = true
			}
			if pr == nil {
				continue
			}
			parsed, ok := e.pktFilter.ParseAllowedOutbound(plainPkt)
			if !ok {
				continue
			}
			reply := e.returnPaths.outbound(pr, parsed)
			flow := tcpFlowHash(parsed)
			if len(plainPkt)+protocol.DataWireOverhead <= outboundWireBufSize {
				if count == 0 {
					firstPeer = pr
				} else if pr != firstPeer {
					samePeer = false
				}
				peers[count] = pr
				flows[count] = flow
				replies[count] = reply
				plainSlice[count] = plainPkt
				dstSlice[count] = b.wireBuffers[count][:]
				count++
			} else {
				samePeer = false
				if wire := e.sealOutboundPacket(nil, pr, plainPkt, nil); wire != nil {
					b.frames[b.count] = outboundFrame{peer: pr, wire: wire, flow: flow, reply: reply}
					b.count++
				}
			}
		}

		if count > 0 {
			sealedOK := false
			if b.count == 0 && samePeer && count >= 4 {
				if n, err := e.cryptoMgr.SealPacketBatchInto(firstPeer.nodeKey, plainSlice[:count], dstSlice[:count], wireOut[:count]); err == nil && n == count {
					var totalBytes uint64
					for i := range count {
						totalBytes += uint64(len(plainSlice[i]))
						b.frames[i] = outboundFrame{peer: firstPeer, wire: wireOut[i], flow: flows[i], reply: replies[i]}
					}
					firstPeer.txBytes.Add(totalBytes)
					b.count = count
					sealedOK = true
				}
			}
			if !sealedOK {
				for i := range count {
					if wire := e.sealOutboundPacket(b.wireBuffers[i][:], peers[i], plainSlice[i], nil); wire != nil {
						b.frames[b.count] = outboundFrame{peer: peers[i], wire: wire, flow: flows[i], reply: replies[i]}
						b.count++
					}
				}
			}
			clear(peers[:count])
			clear(replies[:count])
			clear(plainSlice[:count])
			clear(dstSlice[:count])
			clear(wireOut[:count])
		}

		if b.count > 0 {
			e.dispatchOutboundFrames(b.frames[:b.count], group[:0])
			clear(b.frames[:b.count])
			b.count = 0
		}
		outboundBatchPool.Put(b)
	}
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
				if next.reply != frame.reply || len(next.wire) > protocol.MaxFrameSize {
					break // A single oversized frame must not poison the rest of the group.
				}
				flows[len(group)] = next.flow
				group = append(group, next.wire)
				frames[j] = outboundFrame{}
			}
		}
		e.sendDataBatch(frame.peer, group, flows[:len(group)], frame.reply)
		clear(group)
		frames[i] = outboundFrame{}
	}
}
