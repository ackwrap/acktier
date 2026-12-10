package transport

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	DefaultPeerStreamLanes = 6
	peerLaneDialLimit      = 8
	MaxPeerStreamLanes     = 64
	maxExtraLaneDials      = 16 // across all peers of this driver
	laneProbeTimeout       = 4 * time.Second
	laneRetryInterval      = 5 * time.Second
	extraLaneIdleTimeout   = 45 * time.Second
	flowActiveTTL          = 2 * time.Second
)

// All pool membership, reservations and flow assignments are protected by the
// driver's mu, together with byID. No selection can resurrect a detached socket.
type streamLanePool struct {
	byPeer     map[types.PublicKey]*peerLaneGroup
	dialing    int
	opening    int // dial reservations not yet represented in byID
	reaperOnce sync.Once
}

type peerLaneGroup struct {
	peer       types.PublicKey
	conns      []*tcpPeerConn
	slots      [protocol.DataFlowSlotMax + 1]pinnedFlowSlot
	pending    map[*laneDial]bool
	aliases    map[string]time.Time // previously authenticated inbound addresses only
	retryAfter map[string]time.Time
}

type pinnedFlowSlot struct {
	conn        *tcpPeerConn
	lastSeen    time.Time
	provisional bool // temporarily shared while a new socket authenticates
}

type laneDial struct {
	ctx    context.Context
	cancel context.CancelFunc
	target string
	conn   *tcpPeerConn
	fast   bool
}

type streamLaneTraffic struct {
	lastActiveNano atomic.Int64
	mu             sync.Mutex
	window         int64
	bytes          uint64
}

func (s *streamLaneTraffic) record(now time.Time, bytes int) {
	if bytes == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if nano := now.UnixNano(); nano > s.lastActiveNano.Load() {
		s.lastActiveNano.Store(nano)
	}
	sec := now.Unix()
	if sec > s.window {
		s.window, s.bytes = sec, 0
	}
	s.bytes += uint64(bytes)
}

func (s *streamLaneTraffic) load(now time.Time) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if now.Unix()-s.window > 1 {
		return 0
	}
	return s.bytes
}

func (d *TCPDriver) supportsMultiLane() bool {
	return d.proto == types.ProtoTCP || d.proto == types.ProtoAnyTLS
}

func (d *TCPDriver) SetLaneReadyHandler(fn func(types.PublicKey, types.Endpoint, uint64)) {
	if fn == nil {
		d.onNewLane.Store(nil)
	} else {
		d.onNewLane.Store(&fn)
	}
}

// A valid data frame can identify a candidate peer, but cannot authorize
// sending future traffic on this socket. Challenge the exact connection first.
func (d *TCPDriver) BeginLaneProbe(addr string, id uint64, peer types.PublicKey) uint64 {
	if !d.supportsMultiLane() || id == 0 || peer.IsZero() {
		return 0
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	tc := d.lookupConnLocked(addr, id)
	if tc == nil || tc.group != nil || time.Since(tc.probeAt) < laneRetryInterval ||
		(!tc.expectedPeer.IsZero() && tc.expectedPeer != peer) {
		return 0
	}
	var nonce [8]byte
	rand.Read(nonce[:])
	tc.probeID = max(binary.BigEndian.Uint64(nonce[:]), 1)
	tc.probeAt = time.Now()
	tc.expectedPeer = peer
	return tc.probeID
}

// LaneProbeRole advertises the dialer's reservation. The receiver adopts it
// only from a verified challenge on that very socket.
func (d *TCPDriver) LaneProbeRole(addr string, id uint64) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	tc := d.lookupConnLocked(addr, id)
	return tc != nil && tc.fastLane
}

func (d *TCPDriver) AcceptLaneChallenge(addr string, id uint64, peer types.PublicKey, fast bool) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	tc := d.lookupConnLocked(addr, id)
	if !d.supportsMultiLane() || tc == nil || id == 0 || peer.IsZero() ||
		!tc.expectedPeer.IsZero() && tc.expectedPeer != peer || time.Since(tc.lastLaneReply) < time.Second {
		return false
	}
	if tc.inbound && tc.lastLaneReply.IsZero() {
		tc.fastLane = fast
	}
	tc.lastLaneReply = time.Now()
	tc.expectedPeer = peer
	return true
}

func (d *TCPDriver) ConfirmLaneProbe(addr string, id uint64, peer types.PublicKey, nonce uint64) bool {
	if !d.supportsMultiLane() || id == 0 || nonce == 0 {
		return false
	}
	d.mu.Lock()
	tc := d.lookupConnLocked(addr, id)
	if tc == nil || tc.probeID != nonce || tc.expectedPeer != peer || time.Since(tc.probeAt) > laneProbeTimeout {
		d.mu.Unlock()
		return false
	}
	tc.probeID = 0
	g := d.lanes.byPeer[peer]
	if t := tc.laneTicket; t != nil && (g == nil || !g.pending[t] || t.ctx.Err() != nil) {
		d.mu.Unlock()
		return false
	}
	if g == nil {
		g = &peerLaneGroup{peer: peer}
		if d.lanes.byPeer == nil {
			d.lanes.byPeer = make(map[types.PublicKey]*peerLaneGroup)
		}
		d.lanes.byPeer[peer] = g
	}
	reserved := len(g.pending)
	if tc.laneTicket != nil {
		reserved--
	}
	if len(g.conns)+reserved >= MaxPeerStreamLanes {
		d.mu.Unlock()
		d.removeConn(addr, tc)
		return false
	}
	now := time.Now()
	tc.laneStats.lastActiveNano.CompareAndSwap(0, now.UnixNano())
	tc.group = g
	tc.laneIndex = len(g.conns)
	g.conns = append(g.conns, tc)
	if t := tc.laneTicket; t != nil {
		tc.laneTicket = nil
		d.finishLaneDialLocked(g, t)
		delete(g.retryAfter, tc.dialTarget)
	}
	if !tc.fastLane {
		for i := range g.slots {
			pin := &g.slots[i]
			if pin.provisional && now.Sub(pin.lastSeen) < flowActiveTTL && tc.sameLaneTarget(pin.conn) {
				pin.conn, pin.provisional = tc, false
				break
			}
		}
	}
	if tc.laneStats.load(now) != 0 || g.activeSlots(tc, now) != 0 {
		d.fillLanesLocked(g, tc, now)
	}
	d.mu.Unlock()
	d.lanes.reaperOnce.Do(func() { go d.extraLaneReapLoop() })
	return true
}

func (tc *tcpPeerConn) recordFrameActivity(now time.Time, pkts [][]byte) {
	bulk := 0
	for _, p := range pkts {
		if priority, _ := protocol.ClassifyWireFrame(p); !priority {
			bulk += len(p) + 2
		}
	}
	tc.laneStats.record(now, bulk)
}

func (d *TCPDriver) observeInboundFrames(tc *tcpPeerConn, pkts [][]byte) {
	if !d.supportsMultiLane() {
		return
	}
	now := time.Now()
	var seen uint64
	bulk := 0
	for _, p := range pkts {
		if priority, slot := protocol.ClassifyWireFrame(p); !priority {
			bulk += len(p) + 2
			if slot > 0 {
				seen |= uint64(1) << (slot - 1)
			}
		}
	}
	tc.laneStats.record(now, bulk)
	if seen == 0 {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	g := tc.group
	if g == nil {
		return
	}
	newSlot := false
	for slot := uint8(1); seen != 0; slot, seen = slot+1, seen>>1 {
		if seen&1 == 0 {
			continue
		}
		pin := &g.slots[slot]
		if pin.conn == nil || !tc.sameLaneTarget(pin.conn) || pin.conn.fastLane || now.Sub(pin.lastSeen) >= flowActiveTTL {
			best, busy := g.pick(tc, now)
			// The remote socket is a hint. A simultaneous startup burst can
			// arrive on one lane before any other socket is ready.
			*pin = pinnedFlowSlot{conn: best, provisional: busy}
			newSlot = true
		}
		pin.lastSeen = now
	}
	if newSlot || !now.Before(tc.nextLaneCheck) {
		d.fillLanesLocked(g, tc, now)
	}
}

// Only use parallel sockets to the selected next hop. Inbound connections
// from the same remote host have different, usually non-dialable, source ports.
func (tc *tcpPeerConn) sameLaneTarget(other *tcpPeerConn) bool {
	return tc.addr == other.addr || tc.inbound && other.inbound && tc.laneHost != "" && tc.laneHost == other.laneHost
}

func (g *peerLaneGroup) targetCount(primary *tcpPeerConn) int {
	count := 0
	for _, tc := range g.conns {
		if primary.sameLaneTarget(tc) {
			count++
		}
	}
	return count
}

func (g *peerLaneGroup) activeSlots(primary *tcpPeerConn, now time.Time) int {
	count := 0
	for _, pin := range g.slots {
		if pin.conn != nil && now.Sub(pin.lastSeen) < flowActiveTTL && primary.sameLaneTarget(pin.conn) {
			count++
		}
	}
	return count
}

func (g *peerLaneGroup) pick(primary *tcpPeerConn, now time.Time) (best *tcpPeerConn, busy bool) {
	// Count recent flows only for new assignments. A socket with many dormant
	// HTTP connections is still a good candidate. Existing flows avoid this scan.
	var loads [MaxPeerStreamLanes]uint64
	for _, pin := range g.slots {
		if pin.conn != nil && now.Sub(pin.lastSeen) < flowActiveTTL {
			loads[pin.conn.laneIndex] += 64 << 10
		}
	}
	var lowest uint64
	for _, tc := range g.conns {
		if tc.fastLane || !primary.sameLaneTarget(tc) {
			continue
		}
		score := loads[tc.laneIndex] + tc.laneStats.load(now) + uint64(max(0, tc.writersWaiting.Load()))*(1<<20)
		if best == nil || score < lowest {
			best, lowest = tc, score
		}
	}
	if best == nil {
		// Only the fast socket survived. Retire its reservation while it
		// serves as the bootstrap socket and request a new dedicated lane.
		return primary, true
	}
	return best, lowest != 0
}

func (d *TCPDriver) finishLaneDialLocked(g *peerLaneGroup, t *laneDial) {
	if t.conn == nil {
		d.lanes.opening--
	}
	t.cancel()
	delete(g.pending, t)
	d.lanes.dialing--
}

func (d *TCPDriver) forgetLaneLocked(tc *tcpPeerConn) {
	g := tc.group
	if g == nil {
		return
	}
	g.conns = slices.Delete(g.conns, tc.laneIndex, tc.laneIndex+1)
	for i := tc.laneIndex; i < len(g.conns); i++ {
		g.conns[i].laneIndex = i
	}
	tc.group = nil
	// If the last data socket died, the remaining socket bootstraps the hop
	// until a new dedicated fast lane can be negotiated.
	if g.targetCount(tc) == 1 {
		for _, other := range g.conns {
			if tc.sameLaneTarget(other) {
				other.fastLane = false
				break
			}
		}
	}
	if tc.inbound && len(g.conns) > 0 {
		if g.aliases == nil {
			g.aliases = make(map[string]time.Time)
		}
		if len(g.aliases) >= MaxPeerStreamLanes {
			var oldest string
			for addr, at := range g.aliases {
				if oldest == "" || at.Before(g.aliases[oldest]) {
					oldest = addr
				}
			}
			delete(g.aliases, oldest)
		}
		g.aliases[tc.addr] = time.Now()
	}
	for i, pin := range g.slots {
		if pin.conn == tc {
			g.slots[i] = pinnedFlowSlot{}
		}
	}
	if len(g.conns) == 0 {
		delete(d.lanes.byPeer, g.peer)
		for t := range g.pending {
			d.finishLaneDialLocked(g, t)
		}
	}
}

func (d *TCPDriver) fillLanesLocked(g *peerLaneGroup, primary *tcpPeerConn, now time.Time) {
	addr := primary.dialTarget
	primary.nextLaneCheck = now.Add(500 * time.Millisecond)
	if addr == "" || now.Before(g.retryAfter[addr]) || len(g.conns) >= MaxPeerStreamLanes {
		return
	}
	count, fast := 0, false
	for _, tc := range g.conns {
		if primary.sameLaneTarget(tc) {
			count++
			fast = fast || tc.fastLane
		}
	}
	for t := range g.pending {
		if t.target == addr {
			count++
			fast = fast || t.fast
		}
	}
	want := min(MaxPeerStreamLanes, max(DefaultPeerStreamLanes, 1+g.activeSlots(primary, now)))
	if !fast && count >= 2 {
		want = max(want, count+1)
	}
	for count < want && len(g.conns)+len(g.pending) < MaxPeerStreamLanes && len(g.pending) < peerLaneDialLimit &&
		d.lanes.dialing < maxExtraLaneDials && d.activePoolCountLocked() < maxTCPPeerConns {
		ctx, cancel := context.WithTimeout(context.Background(), laneProbeTimeout)
		t := &laneDial{ctx: ctx, cancel: cancel, target: addr, fast: !fast}
		if g.pending == nil {
			g.pending = make(map[*laneDial]bool)
		}
		g.pending[t] = true
		fast = true
		count++
		d.lanes.dialing++
		d.lanes.opening++
		go d.dialExtraLane(g, t)
	}
}

func (g *peerLaneGroup) dialFailed(target string) {
	if g.retryAfter == nil {
		g.retryAfter = make(map[string]time.Time)
	}
	g.retryAfter[target] = time.Now().Add(500 * time.Millisecond)
}

func (d *TCPDriver) dialExtraLane(g *peerLaneGroup, t *laneDial) {
	conn, err := d.dial(t.ctx, "tcp", t.target)
	d.mu.Lock()
	if err != nil || t.ctx.Err() != nil || !g.pending[t] || d.lanes.byPeer[g.peer] != g {
		if g.pending[t] {
			g.dialFailed(t.target)
			d.finishLaneDialLocked(g, t)
		}
		d.mu.Unlock()
		if conn != nil {
			_ = conn.Close()
		}
		return
	}
	tc := d.newPeerConn(t.target, conn, false)
	tc.dialTarget, tc.expectedPeer, tc.extraLane = t.target, g.peer, true
	tc.laneTicket = t
	tc.fastLane = t.fast
	tc.laneStats.lastActiveNano.Store(time.Now().UnixNano())
	t.conn = tc
	d.lanes.opening--
	d.byID[tc.id] = tc
	d.extraConns++
	d.mu.Unlock()
	go d.readConnLoop(tc)
	if fn := d.onNewLane.Load(); fn != nil {
		(*fn)(g.peer, types.Endpoint{Proto: d.proto, Addr: t.target}, tc.id)
	}
	<-t.ctx.Done()
	d.mu.Lock()
	installed := tc.group == g
	if g.pending[t] {
		g.dialFailed(t.target)
		d.finishLaneDialLocked(g, t)
	}
	d.mu.Unlock()
	if !installed {
		d.removeConn(tc.addr, tc)
	}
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
	d.mu.Lock()
	for _, g := range d.lanes.byPeer {
		for i := len(g.conns) - 1; i >= 0 && len(g.conns) > 1; i-- {
			tc := g.conns[i]
			if !tc.extraLane && !tc.inbound || tc.writersWaiting.Load() != 0 ||
				nowNano-tc.laneStats.lastActiveNano.Load() < int64(extraLaneIdleTimeout) {
				continue
			}
			keep := 1
			siblings := g.targetCount(tc)
			for _, other := range g.conns {
				if tc.sameLaneTarget(other) && (other.writersWaiting.Load() != 0 ||
					nowNano-other.laneStats.lastActiveNano.Load() < int64(extraLaneIdleTimeout)) {
					keep = DefaultPeerStreamLanes
					break
				}
			}
			if siblings <= keep || keep > 1 && tc.fastLane {
				continue
			}
			stale = append(stale, tc)
			d.detachConnLocked(tc)
		}
	}
	d.mu.Unlock()
	for _, tc := range stale {
		tc.close()
	}
}

func streamLaneHost(addr string) string {
	host, _, _ := net.SplitHostPort(addr)
	return host
}
