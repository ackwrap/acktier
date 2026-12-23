package transport

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

// HasPeerLane only considers authenticated connections for the same selected
// endpoint. Equal remote addresses do not imply equal connection instances.
func (d *TCPDriver) HasPeerLane(addr string, peer types.PublicKey, exceptID uint64) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	primary := d.primaryLaneLocked(peer, addr)
	if primary == nil || primary.group == nil || primary.group.peer != peer {
		return false
	}
	if primary.id != exceptID {
		return true
	}
	for _, other := range primary.group.conns {
		if other.id != exceptID && primary.sameLaneTarget(other) {
			return true
		}
	}
	return false
}

// Resolve an obsolete NAT source port only within the authenticated peer and
// host that formerly owned it. Never dial the obsolete source port as a lane.
func (d *TCPDriver) primaryLaneLocked(peer types.PublicKey, addr string) *tcpPeerConn {
	if tc := d.conns[addr]; tc != nil {
		return tc
	}
	if g := d.lanes.byPeer[peer]; g != nil && !g.aliases[addr].IsZero() {
		host := streamLaneHost(addr)
		for _, tc := range g.conns {
			if tc.inbound && tc.laneHost == host {
				return tc
			}
		}
	}
	return nil
}

// Selection only reserves asynchronous dials. Never wait for their handshake.
func (d *TCPDriver) selectLane(peer types.PublicKey, addr string, priority bool, slot uint8) (*tcpPeerConn, error) {
	// An established pin only needs a periodic write to refresh its TTL.
	d.mu.RLock()
	if tc := d.primaryLaneLocked(peer, addr); tc != nil && tc.group != nil && tc.group.peer == peer &&
		(tc.expectedPeer.IsZero() || tc.expectedPeer == peer) && !priority && slot <= protocol.DataFlowSlotMax {
		pin := tc.group.slots[slot]
		now := time.Now()
		if pin.conn != nil && !pin.conn.fastLane && now.Sub(pin.lastSeen) < flowActiveTTL/8 && now.Before(tc.nextLaneCheck) && tc.sameLaneTarget(pin.conn) {
			d.mu.RUnlock()
			return pin.conn, nil
		}
	}
	d.mu.RUnlock()
	d.mu.Lock()
	defer d.mu.Unlock()
	primary := d.primaryLaneLocked(peer, addr)
	if primary != nil && ((!primary.expectedPeer.IsZero() && primary.expectedPeer != peer) ||
		(primary.group != nil && primary.group.peer != peer)) {
		return nil, errors.New("stream belongs to a different peer")
	}
	if primary == nil || primary.group == nil {
		return primary, nil
	}
	g := primary.group
	now := time.Now()
	if priority {
		for _, tc := range g.conns {
			if tc.fastLane && primary.sameLaneTarget(tc) {
				return tc, nil
			}
		}
		return primary, nil
	}
	if slot > protocol.DataFlowSlotMax {
		slot = 0
	}
	pin := &g.slots[slot]
	if pin.conn != nil && !pin.conn.fastLane && now.Sub(pin.lastSeen) < flowActiveTTL && primary.sameLaneTarget(pin.conn) {
		pin.lastSeen = now
		if !now.Before(primary.nextLaneCheck) {
			d.fillLanesLocked(g, primary, now)
		}
		return pin.conn, nil
	}
	best, busy := g.pick(primary, now)
	*pin = pinnedFlowSlot{conn: best, lastSeen: now, provisional: busy}
	d.fillLanesLocked(g, primary, now)
	return best, nil
}

func (d *TCPDriver) SelectPeerConn(peer types.PublicKey, addr string, priority bool, slot uint8) (uint64, string, bool) {
	if !d.supportsMultiLane() {
		if id, ok := d.BoundTxConnID(addr, peer); ok {
			return id, addr, true
		}
		return d.TCPConnectionID(addr), addr, false
	}
	tc, _ := d.selectLane(peer, addr, priority, slot)
	if tc == nil {
		return 0, addr, false
	}
	return tc.id, tc.addr, tc.boundTo(peer)
}

func (tc *tcpPeerConn) boundTo(peer types.PublicKey) bool {
	rx, tx := tc.rxBoundPeer.Load(), tc.txBoundPeer.Load()
	return tc.hasEKM && rx != nil && tx != nil && *rx == peer && *tx == peer
}

func (d *TCPDriver) SendConnPacket(ctx context.Context, addr string, connID uint64, pkt []byte) error {
	if connID == 0 {
		return d.Send(ctx, addr, pkt)
	}
	d.mu.RLock()
	tc := d.lookupConnLocked(addr, connID)
	d.mu.RUnlock()
	if tc == nil {
		return net.ErrClosed
	}
	_, err := d.sendExistingBatch(ctx, tc, [][]byte{pkt})
	return err
}

// Write contiguous runs so an error always reports an exact, already-written
// prefix. Callers retry the suffix; accepted frames must never be sent twice.
func (d *TCPDriver) SendPeerBatch(ctx context.Context, peer types.PublicKey, addr string, pkts [][]byte) (int, error) {
	if !d.supportsMultiLane() || peer.IsZero() {
		return d.SendBatch(ctx, addr, pkts)
	}
	retried := false
	for start := 0; start < len(pkts); {
		if err := ctx.Err(); err != nil {
			return start, err
		}
		prio, slot := protocol.ClassifyWireFrame(pkts[start])
		tc, err := d.selectLane(peer, addr, prio, slot)
		if err != nil {
			return start, err
		}
		end := start + 1
		for end < len(pkts) {
			nextPrio, nextSlot := protocol.ClassifyWireFrame(pkts[end])
			if nextPrio != prio || nextSlot != slot {
				break
			}
			end++
		}
		var n int
		if tc == nil {
			n, err = d.SendBatch(ctx, addr, pkts[start:end])
		} else {
			n, err = d.sendExistingBatch(ctx, tc, pkts[start:end])
		}
		start += n
		if err != nil {
			if !retried && tc != nil && ctx.Err() == nil && err != protocol.ErrFrameTooLarge &&
				d.HasPeerLane(addr, peer, tc.id) {
				retried = true
				continue
			}
			return start, err
		}
		retried = false
	}
	return len(pkts), nil
}
