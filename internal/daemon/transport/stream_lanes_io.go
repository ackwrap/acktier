package transport

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

func (d *TCPDriver) dialableTargetAddr(addr string) string {
	if addr == "" {
		return ""
	}
	d.mu.RLock()
	c := d.conns[addr]
	d.mu.RUnlock()
	if c != nil && c.inbound {
		return ""
	}
	return addr
}

func (d *TCPDriver) reserveExtraDialSlot(g *peerLaneGroup, nowNano int64) bool {
	if g.dialAddr == "" || g.inflightDial >= maxConcurrentExtraDials || len(g.conns)+g.inflightDial >= MaxPeerStreamLanes {
		return false
	}
	if g.lastDialNano != 0 && nowNano-g.lastDialNano < int64(extraLaneDialCooldown) && g.inflightDial > 0 {
		return false
	}
	d.mu.RLock()
	atCap := d.activePoolCountLocked()+d.lanes.extraDials >= maxTCPPeerConns
	d.mu.RUnlock()
	if atCap {
		return false
	}
	g.inflightDial++
	g.lastDialNano = nowNano
	d.lanes.extraDials++
	return true
}

func (d *TCPDriver) dialExtraLane(peer types.PublicKey, addr string) {
	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			d.lanes.mu.Lock()
			if d.lanes.extraDials > 0 {
				d.lanes.extraDials--
			}
			if g := d.lanes.groupLocked(peer, addr, false); g != nil && g.inflightDial > 0 {
				g.inflightDial--
			}
			d.lanes.mu.Unlock()
		})
	}
	defer release()

	d.mu.RLock()
	resetGen := d.resetGen
	select {
	case <-d.closed:
		d.mu.RUnlock()
		return
	default:
	}
	d.mu.RUnlock()

	dialCtx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	conn, err := d.dial(dialCtx, "tcp", addr)
	if err == nil {
		err = dialCtx.Err()
	}
	cancel()
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return
	}

	var tc *tcpPeerConn
	d.mu.Lock()
	select {
	case <-d.closed:
		d.mu.Unlock()
		_ = conn.Close()
		return
	default:
	}
	if d.resetGen != resetGen || d.activePoolCountLocked() >= maxTCPPeerConns {
		d.mu.Unlock()
		_ = conn.Close()
		return
	}
	tc = d.newPeerConn(addr, conn, false)
	tc.dialTarget = addr
	tc.laneStats.lastActiveNano.Store(time.Now().UnixNano())
	if !peer.IsZero() {
		k := peer
		tc.authedPeer.Store(&k)
	}
	if d.conns[addr] == nil {
		d.conns[addr] = tc
	} else {
		tc.extraLane = true
		d.extraConns++
	}
	d.byID[tc.id] = tc
	d.mu.Unlock()

	d.lanes.mu.Lock()
	g := d.lanes.groupLocked(peer, addr, true)
	if len(g.conns) >= MaxPeerStreamLanes {
		d.lanes.mu.Unlock()
		d.removeConn(addr, tc)
		return
	}
	d.lanes.addConnToGroupLocked(g, tc)
	resolvedPeer := g.peer
	d.lanes.mu.Unlock()
	release()

	go d.readConnLoop(tc)
	d.startExtraLaneReaper()

	if fn := d.onNewLane.Load(); fn != nil && !resolvedPeer.IsZero() {
		(*fn)(resolvedPeer, types.Endpoint{Proto: d.proto, Addr: addr}, tc.id)
	}
}

func (d *TCPDriver) startExtraLaneReaper() {
	if !d.supportsMultiLane() {
		return
	}
	d.lanes.reaperOnce.Do(func() {
		go d.extraLaneReapLoop()
	})
}

func (d *TCPDriver) extraLaneReapLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-d.closed:
			return
		case now := <-ticker.C:
			d.reapIdleExtraLanes(now.UnixNano())
		}
	}
}

func (d *TCPDriver) reapIdleExtraLanes(nowNano int64) {
	var stale []*tcpPeerConn
	d.lanes.mu.Lock()
	seen := make(map[*peerLaneGroup]bool, len(d.lanes.byPeer)+len(d.lanes.byAddr))
	checkGroup := func(g *peerLaneGroup) {
		if g == nil || seen[g] {
			return
		}
		seen[g] = true
		for _, tc := range g.conns {
			if !tc.extraLane || len(g.conns)-len(stale) <= 1 {
				continue
			}
			last := tc.laneStats.lastActiveNano.Load()
			if last != 0 && nowNano-last < int64(extraLaneIdleTimeout) {
				continue
			}
			hasPinned := false
			for s := 1; s < len(g.slots); s++ {
				if g.slots[s].connID == tc.id && nowNano-g.slots[s].lastSeenNano < int64(extraLaneIdleTimeout) {
					hasPinned = true
					break
				}
			}
			if !hasPinned {
				stale = append(stale, tc)
			}
		}
	}
	for _, g := range d.lanes.byPeer {
		checkGroup(g)
	}
	for _, g := range d.lanes.byAddr {
		checkGroup(g)
	}
	d.lanes.mu.Unlock()

	for _, tc := range stale {
		d.removeConn(tc.addr, tc)
	}
}

// SelectPeerConn chooses an active lane for (peer, addr, priority, flowSlot),
// returning its connID, actual map key addr, and whether it is mutually EKM-bound to peer.
func (d *TCPDriver) SelectPeerConn(peer types.PublicKey, addr string, priority bool, flowSlot uint8) (connID uint64, connAddr string, bound bool) {
	if !d.supportsMultiLane() {
		if !peer.IsZero() {
			if id, ok := d.BoundTxConnID(addr, peer); ok {
				return id, addr, true
			}
		}
		return d.TCPConnectionID(addr), addr, false
	}
	dialTarget := d.dialableTargetAddr(addr)
	nowNano := time.Now().UnixNano()
	var chosen *tcpPeerConn
	var asyncDial string

	d.lanes.mu.Lock()
	g := d.lanes.groupLocked(peer, dialTarget, false)
	if g != nil && len(g.conns) > 0 {
		chosen, asyncDial = d.chooseLaneLocked(g, priority, flowSlot, nowNano)
	}
	d.lanes.mu.Unlock()

	if asyncDial != "" {
		go d.dialExtraLane(peer, asyncDial)
	}
	if chosen == nil && addr != "" {
		d.mu.RLock()
		chosen = d.conns[addr]
		d.mu.RUnlock()
		if chosen != nil && !peer.IsZero() {
			d.RegisterPeerStream(addr, chosen.id, peer, dialTarget)
		}
	}
	if chosen == nil {
		return 0, "", false
	}
	isBound := false
	if d.supportsStreamBinding() && !peer.IsZero() && chosen.hasEKM {
		rx := chosen.rxBoundPeer.Load()
		tx := chosen.txBoundPeer.Load()
		isBound = rx != nil && *rx == peer && tx != nil && *tx == peer
	}
	return chosen.id, chosen.addr, isBound
}

// SendConnPacket sends a single control frame (such as PacketMeshBind) on an exact connID.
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

// SendPeerBatch dispatches a batch of frames for peer across the peer's 1..64
// stream lane pool (routing control/Ping/ICMP/DNS to the clean Fast Lane and
// pinning concurrent bulk flows across on-demand Bulk Lanes).
func (d *TCPDriver) SendPeerBatch(ctx context.Context, peer types.PublicKey, addr string, pkts [][]byte) (int, error) {
	if !d.supportsMultiLane() || peer.IsZero() {
		return d.SendBatch(ctx, addr, pkts)
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if len(pkts) == 0 {
		return 0, nil
	}

	dialTarget := d.dialableTargetAddr(addr)
	d.lanes.mu.Lock()
	g := d.lanes.groupLocked(peer, dialTarget, false)
	hasGroupConns := g != nil && len(g.conns) > 0
	d.lanes.mu.Unlock()

	if !hasGroupConns {
		d.mu.RLock()
		existing := d.conns[addr]
		d.mu.RUnlock()
		if existing != nil {
			d.RegisterPeerStream(addr, existing.id, peer, dialTarget)
		} else {
			tc, err := d.dialPeer(ctx, addr)
			if err != nil {
				return 0, err
			}
			d.RegisterPeerStream(addr, tc.id, peer, addr)
		}
	} else if dialTarget != "" {
		d.mu.RLock()
		c := d.conns[dialTarget]
		d.mu.RUnlock()
		d.lanes.mu.Lock()
		if grp := d.lanes.groupLocked(peer, dialTarget, true); grp != nil && c != nil {
			d.lanes.addConnToGroupLocked(grp, c)
		}
		d.lanes.mu.Unlock()
	}

	type laneRun struct {
		tc   *tcpPeerConn
		pkts [][]byte
	}
	var (
		prioScratch [64][]byte
		prioPkts    = prioScratch[:0]
		prioConn    *tcpPeerConn
		runsScratch [16]laneRun
		runs        = runsScratch[:0]
		asyncDials  [4]string
		dialCount   int
	)

	nowNano := time.Now().UnixNano()
	d.lanes.mu.Lock()
	g = d.lanes.groupLocked(peer, "", false)
	if g == nil || len(g.conns) == 0 {
		d.lanes.mu.Unlock()
		return d.SendBatch(ctx, addr, pkts)
	}
	for _, pkt := range pkts {
		prio, slot := protocol.ClassifyWireFrame(pkt)
		tc, newDial := d.chooseLaneLocked(g, prio, slot, nowNano)
		if newDial != "" && dialCount < len(asyncDials) {
			asyncDials[dialCount] = newDial
			dialCount++
		}
		if tc == nil {
			tc = g.conns[0]
		}
		if prio {
			if prioConn == nil {
				prioConn = tc
			}
			if tc == prioConn {
				prioPkts = append(prioPkts, pkt)
				continue
			}
		}
		placed := false
		for i := range runs {
			if runs[i].tc == tc {
				runs[i].pkts = append(runs[i].pkts, pkt)
				placed = true
				break
			}
		}
		if !placed {
			runs = append(runs, laneRun{tc: tc, pkts: [][]byte{pkt}})
		}
	}
	d.lanes.mu.Unlock()

	for i := range dialCount {
		go d.dialExtraLane(peer, asyncDials[i])
	}

	writeLane := func(tc *tcpPeerConn, batch [][]byte) error {
		n, err := d.sendExistingBatch(ctx, tc, batch)
		if err == nil {
			return nil
		}
		if err == context.Canceled || err == context.DeadlineExceeded || err == protocol.ErrFrameTooLarge {
			return err
		}
		rem := batch[n:]
		d.lanes.mu.Lock()
		var fallback *tcpPeerConn
		if grp := d.lanes.groupLocked(peer, "", false); grp != nil && len(grp.conns) > 0 {
			fallback = grp.conns[0]
		}
		d.lanes.mu.Unlock()
		if fallback != nil && fallback != tc {
			m, fErr := d.sendExistingBatch(ctx, fallback, rem)
			if fErr == nil {
				return nil
			}
			rem = rem[m:]
		}
		if tc.inbound && (fallback == nil || fallback.inbound) {
			return err
		}
		target := addr
		if tc.dialTarget != "" {
			target = tc.dialTarget
		}
		_, rErr := d.SendBatch(ctx, target, rem)
		return rErr
	}

	if len(prioPkts) > 0 && prioConn != nil {
		if err := writeLane(prioConn, prioPkts); err != nil {
			return 0, err
		}
	}
	for _, r := range runs {
		if err := writeLane(r.tc, r.pkts); err != nil {
			return 0, err
		}
	}
	return len(pkts), nil
}
