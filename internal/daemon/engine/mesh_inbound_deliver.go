package engine

import (
	"time"

	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

// deliverRelayedInnerBatch coalesces verified PacketData frames arriving at this
// destination node via either Peer Mesh or Center Relay into parallel batch AEAD
// decryption and WritePacketBatch / async tunWriteLoop (enabling Linux GRO and
// WinTUN batch writes on multi-hop paths).
func (e *Engine) deliverRelayedInnerBatch(srcMode incomingSource, srcs []types.PublicKey, inners [][]byte, returns []returnRoute, lease *time.Time) {
	if len(inners) == 0 || lease == nil || !time.Now().Before(*lease) {
		return
	}
	retAt := func(i int) returnRoute {
		if i < len(returns) {
			return returns[i]
		}
		return returnRoute{}
	}
	if len(inners) == 1 {
		e.handleIncomingWirePacketWithReturn(inners[0], types.Endpoint{}, srcMode, srcs[0], retAt(0), 0)
		return
	}
	writer, _ := e.tunDev.(tun.PacketBatchWriter)
	if writer != nil && !tun.AcceptsBorrowedPackets(e.tunDev) {
		writer = nil
	}
	asyncWrite := e.tunWriteCh != nil && writer != nil
	var cache inboundBatchCache
	if e.kernelGateway != nil {
		cache.beginKernel(e, lease)
		defer cache.flushKernel(e)
	}
	defer cache.flush()
	if asyncWrite && len(inners) >= 16 && len(inners) <= maxInboundBatch {
		if !e.isRunning() {
			return
		}
		allSmallData := true
		for _, pkt := range inners {
			if len(pkt) < protocol.HeaderMinSize || len(pkt) > outboundWireBufSize || protocol.PacketType(pkt[2]) != protocol.PacketData {
				allSmallData = false
				break
			}
		}
		if allSmallData {
			rxBatch := tunWriteBatchPool.Get().(*tunWriteBatch)
			var dsts [maxInboundBatch][]byte
			var peers [maxInboundBatch]types.PublicKey
			var plains [maxInboundBatch][]byte
			var errs [maxInboundBatch]error
			for i := range inners {
				dsts[i] = rxBatch.bufs[i][protocol.DataHeaderSize:protocol.DataHeaderSize]
			}
			e.cryptoMgr.OpenPacketBatchInto(inners, dsts[:len(inners)], peers[:len(inners)], plains[:len(inners)], errs[:len(inners)])
			for i := range inners {
				if plain := e.acceptDecryptedInboundDataWithReturn(peers[i], plains[i], errs[i], types.Endpoint{}, srcMode, srcs[i], retAt(i), &cache); plain != nil {
					end := protocol.DataHeaderSize + len(plain)
					rxBatch.packets[rxBatch.count] = rxBatch.bufs[i][:end:end]
					rxBatch.count++
				}
			}
			if rxBatch.count == 0 {
				tunWriteBatchPool.Put(rxBatch)
				return
			}
			rxBatch.lease = lease
			select {
			case e.tunWriteCh <- rxBatch:
			case <-e.closedCh:
				clear(rxBatch.packets[:rxBatch.count])
				rxBatch.count = 0
				rxBatch.lease = nil
				tunWriteBatchPool.Put(rxBatch)
			}
			return
		}
	}
	var incoming [maxInboundBatch][]byte
	var rxBatch *tunWriteBatch
	count := 0
	flushTUN := func() {
		if asyncWrite {
			if rxBatch == nil || rxBatch.count == 0 {
				return
			}
			b := rxBatch
			rxBatch = nil
			b.lease = lease
			select {
			case e.tunWriteCh <- b:
			case <-e.closedCh:
				clear(b.packets[:b.count])
				b.count = 0
				b.lease = nil
				tunWriteBatchPool.Put(b)
			}
			return
		}
		if count == 0 {
			return
		}
		if e.controlUntil.Load() == lease && time.Now().Before(*lease) {
			_ = writer.WritePacketBatch(incoming[:count], protocol.DataHeaderSize)
		}
		count = 0
	}
	defer func() {
		if rxBatch != nil {
			clear(rxBatch.packets[:rxBatch.count])
			rxBatch.count = 0
			rxBatch.lease = nil
			tunWriteBatchPool.Put(rxBatch)
		}
	}()

	for i, pkt := range inners {
		pType, _, _, err := protocol.ParseHeader(pkt)
		if err != nil {
			continue
		}
		if pType == protocol.PacketData && (writer != nil || cache.kernelLease != nil) {
			if !e.isRunning() {
				return
			}
			if writer == nil {
				if plain := e.acceptInboundDataWithReturnCached(pkt, types.Endpoint{}, srcMode, srcs[i], retAt(i), &cache); plain != nil {
					e.writeLocalIPPacket(plain, lease)
				}
				continue
			}
			if asyncWrite && len(pkt) <= outboundWireBufSize {
				if rxBatch == nil {
					rxBatch = tunWriteBatchPool.Get().(*tunWriteBatch)
				}
				slot := &rxBatch.bufs[rxBatch.count]
				if plain := e.acceptInboundDataIntoWithReturn(slot[protocol.DataHeaderSize:protocol.DataHeaderSize], pkt, types.Endpoint{}, srcMode, srcs[i], retAt(i), &cache); plain != nil {
					end := protocol.DataHeaderSize + len(plain)
					rxBatch.packets[rxBatch.count] = slot[:end:end]
					rxBatch.count++
					if rxBatch.count == maxInboundBatch {
						flushTUN()
					}
				}
				continue
			}
			if asyncWrite {
				if plain := e.acceptInboundDataWithReturnCached(pkt, types.Endpoint{}, srcMode, srcs[i], retAt(i), &cache); plain != nil {
					if rxBatch == nil {
						rxBatch = tunWriteBatchPool.Get().(*tunWriteBatch)
					}
					owned := make([]byte, protocol.DataHeaderSize+len(plain))
					copy(owned[protocol.DataHeaderSize:], plain)
					rxBatch.packets[rxBatch.count] = owned
					rxBatch.count++
					if rxBatch.count == maxInboundBatch {
						flushTUN()
					}
				}
				continue
			}
			if plain := e.acceptInboundDataWithReturnCached(pkt, types.Endpoint{}, srcMode, srcs[i], retAt(i), &cache); plain != nil {
				end := protocol.DataHeaderSize + len(plain)
				incoming[count] = pkt[:end:end]
				count++
				if count == len(incoming) {
					flushTUN()
				}
			}
			continue
		}
		cache.flushKernel(e)
		cache.flush()
		flushTUN()
		e.handleIncomingWirePacketWithReturn(pkt, types.Endpoint{}, srcMode, srcs[i], retAt(i), 0)
		cache = inboundBatchCache{}
		cache.beginKernel(e, lease)
	}
	flushTUN()
}
