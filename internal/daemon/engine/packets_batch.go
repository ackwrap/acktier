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
	inputs, dsts, out [maxOutboundBatch][]byte
	wireBuffers       [maxOutboundBatch][outboundWireBufSize]byte
	frames            [maxOutboundBatch]outboundFrame
	count             int
}

var outboundBatchPool = sync.Pool{
	New: func() any { return new(outboundBatch) },
}

type tunWriteBatch struct {
	bufs    [][outboundWireBufSize]byte
	packets [maxInboundBatch][]byte
	count   int
	lease   *time.Time
}

var tunWriteBatchPool = sync.Pool{
	New: func() any { return &tunWriteBatch{bufs: make([][outboundWireBufSize]byte, maxInboundBatch)} },
}

var tunSinglePool = sync.Pool{
	New: func() any { return &tunWriteBatch{bufs: make([][outboundWireBufSize]byte, 1)} },
}

func (b *tunWriteBatch) appendOwned(plain []byte) {
	size := protocol.DataHeaderSize + len(plain)
	buf := b.bufs[b.count][:]
	if size > len(buf) {
		buf = make([]byte, size)
	}
	copy(buf[protocol.DataHeaderSize:], plain)
	b.packets[b.count] = buf[:size:size]
	b.count++
}

func (b *tunWriteBatch) release() {
	clear(b.packets[:b.count])
	b.count = 0
	b.lease = nil
	if len(b.bufs) == 1 {
		tunSinglePool.Put(b)
	} else {
		tunWriteBatchPool.Put(b)
	}
}

// Drain only already queued packets. Keep the original FIFO across single
// and batch submissions, and never combine different policy snapshots.
func (e *Engine) tunWriteLoop(writer tun.PacketBatchWriter) {
	defer close(e.tunWriteDone)
	var pending *tunWriteBatch
	var parts [maxInboundBatch]*tunWriteBatch
	var packets [maxInboundBatch][]byte
	for {
		if pending == nil {
			select {
			case <-e.closedCh:
				return
			case pending = <-e.tunWriteCh:
			}
		}
		lease := pending.lease
		n, k := 0, 0
		for pending != nil && pending.lease == lease && n+pending.count <= len(packets) && k < len(parts) {
			parts[k] = pending
			k++
			n += copy(packets[n:], pending.packets[:pending.count])
			pending = nil
			if n == len(packets) {
				break
			}
			select {
			case pending = <-e.tunWriteCh:
			default:
			}
		}
		if n > 0 && e.isLeaseActive(lease) {
			_ = writer.WritePacketBatch(packets[:n], protocol.DataHeaderSize)
		}
		clear(packets[:n])
		for i, b := range parts[:k] {
			b.release()
			parts[i] = nil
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
	b := tunSinglePool.Get().(*tunWriteBatch)
	b.appendOwned(plainIP)
	b.lease = lease
	select {
	case e.tunWriteCh <- b:
	case <-e.closedCh:
		b.release()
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
				for _, plainIP := range chunk {
					b.appendOwned(plainIP)
				}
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
		for _, plainIP := range chunk {
			b.appendOwned(plainIP)
		}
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
			// Collect the burst directly into plainBufs so same-peer bursts >= 24
			// can be encrypted in parallel across CPU cores with zero extra copy.
			count, wireBytes := 0, 0
			if batchReady != nil {
				readSizes[0] = len(firstPkt)
				extra, _ := batchReady.TryReadPacketBatch(readDsts[1:], readSizes[1:])
				total := 1 + extra
				for idx := 0; idx < total; idx++ {
					pkt := plainBufs[idx][:readSizes[idx]]
					if peer, flow, reply := e.routeOutboundPacketCached(pkt, &txCache); peer != nil {

						peers[count] = peer
						flows[count] = flow
						replies[count] = reply
						plainSlice[count] = pkt
						count++
					}
				}
			} else {
				pkt := firstPkt
				for reads := 1; ; reads++ {
					if peer, flow, reply := e.routeOutboundPacketCached(pkt, &txCache); peer != nil {

						peers[count] = peer
						flows[count] = flow
						replies[count] = reply
						plainSlice[count] = pkt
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
			sealedCount := e.sealRoutedBatch(b, plainSlice[:count], peers[:count], flows[:count], replies[:count])
			clear(peers[:count])
			clear(replies[:count])
			clear(plainSlice[:count])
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
		if reply.active() {
			effMTU = e.returnPathMTU(peer, reply)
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
			e.clampReturnMSS(peer, reply, parsed, pkt)
		}
		if len(pkt) > effMTU {
			if ptb := pktutil.BuildPacketTooBig(pkt, effMTU); len(ptb) > 0 {
				_ = e.tunDev.WritePacket(ptb)
			}
			return nil, 0, returnRoute{}
		}
	}
	if viaExit {
		if parsed.IsEchoRequest() && e.simulateExitEcho(peer, parsed) {
			return nil, 0, returnRoute{}
		}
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
			e.clampReturnMSS(pr, reply, parsed, plainPkt)
			flow := tcpFlowHash(parsed)

			peers[count] = pr
			flows[count] = flow
			replies[count] = reply
			plainSlice[count] = plainPkt
			count++
		}

		if count > 0 {
			b.count = e.sealRoutedBatch(b, plainSlice[:count], peers[:count], flows[:count], replies[:count])
			clear(peers[:count])
			clear(replies[:count])
			clear(plainSlice[:count])
		}

		if b.count > 0 {
			e.dispatchOutboundFrames(b.frames[:b.count], group[:0])
			clear(b.frames[:b.count])
			b.count = 0
		}
		outboundBatchPool.Put(b)
	}
}

// Group by peer for sealing, then compact results in input order. A control
// flow or a peer awaiting a handshake cannot force other peers off the batch path.
func (e *Engine) sealRoutedBatch(b *outboundBatch, plain [][]byte, peers []*peerRuntime, flows []uint64, replies []returnRoute) int {
	var positions [maxOutboundBatch]int
	inputs, dsts, out := b.inputs[:], b.dsts[:], b.out[:]
	for i, pr := range peers {
		if pr == nil {
			continue
		}
		n := 0
		for j := i; j < len(peers); j++ {
			if peers[j] != pr {
				continue
			}
			peers[j] = nil
			positions[n] = j
			inputs[n] = plain[j]
			dsts[n] = b.wireBuffers[j][:]
			n++
		}
		batched := false
		if n >= 4 {
			count, err := e.cryptoMgr.SealPacketBatchInto(pr.nodeKey, inputs[:n], dsts[:n], out[:n])
			batched = err == nil && count == n
		}
		var total uint64
		for k, j := range positions[:n] {
			wire := out[k]
			if batched {
				total += uint64(len(plain[j]))
			} else {
				wire = e.sealOutboundPacket(dsts[k], pr, plain[j], nil)
			}
			b.frames[j] = outboundFrame{peer: pr, wire: wire, flow: flows[j], reply: replies[j]}
		}
		if batched {
			pr.txBytes.Add(total)
		}
	}
	n := 0
	for i := range plain {
		if b.frames[i].wire != nil {
			if n != i {
				b.frames[n] = b.frames[i]
			}
			n++
		}
	}
	clear(inputs[:len(plain)])
	clear(dsts[:len(plain)])
	clear(out[:len(plain)])
	clear(b.frames[n:len(plain)])
	return n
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
