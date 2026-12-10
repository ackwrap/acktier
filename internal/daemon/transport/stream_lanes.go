package transport

import (
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	// SoftPeerStreamLanes is the first on-demand scaling tier per TCP/AnyTLS hop:
	// 1 clean low-latency fast lane + up to 7 primary bulk data lanes.
	SoftPeerStreamLanes = 8
	// MaxPeerStreamLanes is the hard upper cap per peer hop when all 8 lanes are
	// actively busy and additional concurrent application flows arrive.
	MaxPeerStreamLanes = 64

	maxConcurrentExtraDials = 4
	laneActivityWindowNano  = int64(time.Second)
	laneWarmBulkThreshold   = 8 << 10  // 8 KiB bulk TX/RX opens a 2nd lane so fast lane stays empty
	laneBusyThreshold       = 24 << 10 // 24 KiB/s marks a bulk lane as occupied (not idle)
	laneSaturatedThreshold  = 96 << 10 // 96 KiB/s (or write contention) marks a bulk lane as full for >8..64 scaling
	flowActiveTTL           = 2 * time.Second
	flowPinTTL              = 10 * time.Second
	extraLaneIdleTimeout    = 45 * time.Second
	extraLaneDialCooldown   = 150 * time.Millisecond
)

type streamLaneTraffic struct {
	lastActiveNano atomic.Int64
	lastBulkNano   atomic.Int64
	winStartNano   atomic.Int64
	curBulkBytes   atomic.Uint64
	prevBulkBytes  atomic.Uint64
}

func (t *streamLaneTraffic) record(nowNano int64, totalBytes, bulkBytes int) {
	if totalBytes > 0 {
		t.lastActiveNano.Store(nowNano)
	}
	if bulkBytes <= 0 {
		return
	}
	t.lastBulkNano.Store(nowNano)
	win := t.winStartNano.Load()
	if win == 0 {
		if t.winStartNano.CompareAndSwap(0, nowNano) {
			t.curBulkBytes.Add(uint64(bulkBytes))
			return
		}
		win = t.winStartNano.Load()
	}
	if nowNano-win >= laneActivityWindowNano {
		if t.winStartNano.CompareAndSwap(win, nowNano) {
			prev := t.curBulkBytes.Swap(uint64(bulkBytes))
			if nowNano-win >= 2*laneActivityWindowNano {
				prev = 0
			}
			t.prevBulkBytes.Store(prev)
			return
		}
	}
	t.curBulkBytes.Add(uint64(bulkBytes))
}

func (t *streamLaneTraffic) recentBulkBytes(nowNano int64) uint64 {
	win := t.winStartNano.Load()
	if win == 0 || nowNano-win >= 2*laneActivityWindowNano {
		return 0
	}
	cur := t.curBulkBytes.Load()
	if nowNano-win >= laneActivityWindowNano {
		return cur
	}
	return max(cur, t.prevBulkBytes.Load())
}

type pinnedFlowSlot struct {
	connID        uint64
	lastSeenNano  int64
	sharedInitial bool // true when placed onto an already-occupied lane while extra lanes are opening
}

type peerLaneGroup struct {
	peer         types.PublicKey
	dialAddr     string
	conns        []*tcpPeerConn // sorted ascending by tc.id
	slots        [protocol.DataFlowSlotMax + 1]pinnedFlowSlot
	rxSlotNano   [protocol.DataFlowSlotMax + 1]int64
	inflightDial int
	lastDialNano int64
}

type streamLanePool struct {
	mu         sync.Mutex
	byPeer     map[types.PublicKey]*peerLaneGroup
	byAddr     map[string]*peerLaneGroup
	extraDials int
	reaperOnce sync.Once
}

func (d *TCPDriver) supportsMultiLane() bool {
	return d.proto == types.ProtoTCP || d.proto == types.ProtoAnyTLS
}

// SetLaneReadyHandler installs a callback invoked whenever a secondary outbound
// TCP/AnyTLS lane finishes dialing so Engine can immediately authenticate/bind it.
func (d *TCPDriver) SetLaneReadyHandler(fn func(peer types.PublicKey, ep types.Endpoint, connID uint64)) {
	if fn == nil {
		d.onNewLane.Store(nil)
		return
	}
	d.onNewLane.Store(&fn)
}

func (tc *tcpPeerConn) recordFrameActivity(now time.Time, pkts [][]byte) {
	total, bulk := 0, 0
	for _, p := range pkts {
		n := len(p) + 2
		total += n
		prio, _ := protocol.ClassifyWireFrame(p)
		if !prio {
			bulk += n
		}
	}
	tc.laneStats.record(now.UnixNano(), total, bulk)
}

func (d *TCPDriver) observeInboundFrames(tc *tcpPeerConn, pkts [][]byte) {
	if len(pkts) == 0 {
		return
	}
	now := time.Now()
	nowNano := now.UnixNano()
	total, bulk := 0, 0
	var seenSlots [8]uint8
	seenCount := 0
	for _, p := range pkts {
		n := len(p) + 2
		total += n
		prio, slot := protocol.ClassifyWireFrame(p)
		if !prio {
			bulk += n
			if slot > 0 && seenCount < len(seenSlots) && !slices.Contains(seenSlots[:seenCount], slot) {
				seenSlots[seenCount] = slot
				seenCount++
			}
		}
	}
	tc.laneStats.record(nowNano, total, bulk)
	if bulk == 0 || !d.supportsMultiLane() {
		return
	}
	peerPtr := tc.authedPeer.Load()
	if peerPtr == nil {
		peerPtr = tc.rxBoundPeer.Load()
	}
	if peerPtr == nil && tc.dialTarget == "" {
		return
	}
	var peer types.PublicKey
	if peerPtr != nil {
		peer = *peerPtr
	}
	dialAddr, shouldDial := d.recordInboundSlotsAndCheckScale(peer, tc, seenSlots[:seenCount], nowNano)
	if shouldDial && dialAddr != "" {
		go d.dialExtraLane(peer, dialAddr)
	}
}

func (d *TCPDriver) recordInboundSlotsAndCheckScale(peer types.PublicKey, tc *tcpPeerConn, slots []uint8, nowNano int64) (string, bool) {
	d.lanes.mu.Lock()
	defer d.lanes.mu.Unlock()
	g := d.lanes.groupLocked(peer, tc.dialTarget, false)
	if g == nil {
		return "", false
	}
	d.lanes.addConnToGroupLocked(g, tc)
	for _, slot := range slots {
		if int(slot) < len(g.rxSlotNano) {
			g.rxSlotNano[slot] = nowNano
		}
	}
	if g.dialAddr == "" {
		return "", false
	}
	wantExtra := d.lanes.wantExtraDialOnRxLocked(g, tc, nowNano)
	if !wantExtra || !d.reserveExtraDialSlot(g, nowNano) {
		return "", false
	}
	return g.dialAddr, true
}

func (p *streamLanePool) wantExtraDialOnRxLocked(g *peerLaneGroup, tc *tcpPeerConn, nowNano int64) bool {
	total := len(g.conns) + g.inflightDial
	if total >= MaxPeerStreamLanes {
		return false
	}
	if total <= 1 {
		return tc.laneStats.recentBulkBytes(nowNano) >= laneWarmBulkThreshold
	}
	activeSlots := g.countActiveSlotsLocked(nowNano)
	bulkLanes := total - 1
	if activeSlots <= bulkLanes {
		return false
	}
	if total < SoftPeerStreamLanes {
		return true
	}
	return g.allBulkLanesSaturatedLocked(nowNano)
}

func (p *streamLanePool) groupLocked(peer types.PublicKey, dialAddr string, create bool) *peerLaneGroup {
	var g *peerLaneGroup
	if !peer.IsZero() && p.byPeer != nil {
		g = p.byPeer[peer]
	}
	if g == nil && dialAddr != "" && p.byAddr != nil {
		g = p.byAddr[dialAddr]
	}
	if g == nil {
		if !create {
			return nil
		}
		g = &peerLaneGroup{peer: peer, dialAddr: dialAddr}
	}
	if !peer.IsZero() && g.peer.IsZero() {
		g.peer = peer
	}
	if dialAddr != "" && g.dialAddr != dialAddr {
		if p.byAddr != nil && g.dialAddr != "" && p.byAddr[g.dialAddr] == g {
			delete(p.byAddr, g.dialAddr)
		}
		g.dialAddr = dialAddr
	}
	if !g.peer.IsZero() {
		if p.byPeer == nil {
			p.byPeer = make(map[types.PublicKey]*peerLaneGroup)
		}
		if existing := p.byPeer[g.peer]; existing != nil && existing != g {
			p.mergeGroupsLocked(existing, g)
			g = existing
		} else {
			p.byPeer[g.peer] = g
		}
	}
	if g.dialAddr != "" {
		if p.byAddr == nil {
			p.byAddr = make(map[string]*peerLaneGroup)
		}
		p.byAddr[g.dialAddr] = g
	}
	return g
}

func (p *streamLanePool) mergeGroupsLocked(dst, src *peerLaneGroup) {
	if dst.dialAddr == "" && src.dialAddr != "" {
		dst.dialAddr = src.dialAddr
	}
	dst.inflightDial += src.inflightDial
	for _, tc := range src.conns {
		p.addConnToGroupLocked(dst, tc)
	}
	for slot := 1; slot < len(src.slots); slot++ {
		if dst.slots[slot].connID == 0 || src.slots[slot].lastSeenNano > dst.slots[slot].lastSeenNano {
			dst.slots[slot] = src.slots[slot]
		}
		if src.rxSlotNano[slot] > dst.rxSlotNano[slot] {
			dst.rxSlotNano[slot] = src.rxSlotNano[slot]
		}
	}
	if src.dialAddr != "" && p.byAddr != nil && p.byAddr[src.dialAddr] == src {
		p.byAddr[src.dialAddr] = dst
	}
}

func (p *streamLanePool) addConnToGroupLocked(g *peerLaneGroup, tc *tcpPeerConn) {
	if tc == nil {
		return
	}
	for _, existing := range g.conns {
		if existing.id == tc.id {
			return
		}
	}
	idx := len(g.conns)
	for idx > 0 && g.conns[idx-1].id > tc.id {
		idx--
	}
	g.conns = slices.Insert(g.conns, idx, tc)
}

func (p *streamLanePool) removeConn(tc *tcpPeerConn) {
	if tc == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	removeFrom := func(g *peerLaneGroup) {
		if g == nil {
			return
		}
		for i, c := range g.conns {
			if c.id == tc.id {
				g.conns = slices.Delete(g.conns, i, i+1)
				break
			}
		}
		for slot := 1; slot < len(g.slots); slot++ {
			if g.slots[slot].connID == tc.id {
				g.slots[slot] = pinnedFlowSlot{}
			}
		}
	}
	if ptr := tc.authedPeer.Load(); ptr != nil && p.byPeer != nil {
		removeFrom(p.byPeer[*ptr])
	}
	if ptr := tc.rxBoundPeer.Load(); ptr != nil && p.byPeer != nil {
		removeFrom(p.byPeer[*ptr])
	}
	if tc.dialTarget != "" && p.byAddr != nil {
		removeFrom(p.byAddr[tc.dialTarget])
	}
	if p.byAddr != nil {
		removeFrom(p.byAddr[tc.addr])
	}
}

func (p *streamLanePool) removePeer(peer types.PublicKey) []*tcpPeerConn {
	if peer.IsZero() {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	g := p.byPeer[peer]
	if g == nil {
		return nil
	}
	delete(p.byPeer, peer)
	if g.dialAddr != "" && p.byAddr[g.dialAddr] == g {
		delete(p.byAddr, g.dialAddr)
	}
	out := slices.Clone(g.conns)
	g.conns = nil
	return out
}

func (p *streamLanePool) reset() {
	p.mu.Lock()
	p.byPeer = nil
	p.byAddr = nil
	p.extraDials = 0
	p.mu.Unlock()
}

func (p *streamLanePool) promoteOutboundLocked(addr string, exclude *tcpPeerConn) *tcpPeerConn {
	p.mu.Lock()
	defer p.mu.Unlock()
	g := p.byAddr[addr]
	if g == nil {
		return nil
	}
	for _, tc := range g.conns {
		if tc != exclude && !tc.inbound && tc.dialTarget == addr {
			return tc
		}
	}
	return nil
}

// RegisterPeerStream associates an authenticated TCP/AnyTLS stream instance
// (inbound or outbound) with peer so return and multi-hop traffic can split
// across all authenticated lanes belonging to peer.
func (d *TCPDriver) RegisterPeerStream(addr string, connID uint64, peer types.PublicKey, dialAddr string) {
	if !d.supportsMultiLane() || peer.IsZero() {
		return
	}
	d.mu.RLock()
	tc := d.lookupConnLocked(addr, connID)
	d.mu.RUnlock()
	if tc != nil {
		if cur := tc.authedPeer.Load(); cur != nil {
			if *cur != peer {
				return
			}
		} else {
			k := peer
			if !tc.authedPeer.CompareAndSwap(nil, &k) {
				if got := tc.authedPeer.Load(); got == nil || *got != peer {
					return
				}
			}
		}
		if tc.inbound {
			dialAddr = ""
		} else if dialAddr == "" {
			dialAddr = tc.dialTarget
		}
	}
	d.lanes.mu.Lock()
	g := d.lanes.groupLocked(peer, dialAddr, tc != nil || dialAddr != "")
	if g != nil && tc != nil {
		d.lanes.addConnToGroupLocked(g, tc)
	}
	d.lanes.mu.Unlock()
	d.startExtraLaneReaper()
}

func (g *peerLaneGroup) countActiveSlotsLocked(nowNano int64) int {
	n := 0
	for slot := 1; slot < len(g.slots); slot++ {
		txActive := g.slots[slot].connID != 0 && nowNano-g.slots[slot].lastSeenNano <= int64(flowActiveTTL)
		rxActive := g.rxSlotNano[slot] != 0 && nowNano-g.rxSlotNano[slot] <= int64(flowActiveTTL)
		if txActive || rxActive {
			n++
		}
	}
	return n
}

// pickFastConnLocked designates 1 connection with zero bulk traffic (or lowest
// backlog) as the dedicated Fast Lane for Ping/Control/ICMP/DNS.
func (g *peerLaneGroup) pickFastConnLocked(nowNano int64) *tcpPeerConn {
	if len(g.conns) == 0 {
		return nil
	}
	if len(g.conns) == 1 {
		return g.conns[0]
	}
	var slotCounts [MaxPeerStreamLanes]int
	for slot := 1; slot < len(g.slots); slot++ {
		cid := g.slots[slot].connID
		if cid == 0 || nowNano-g.slots[slot].lastSeenNano > int64(flowActiveTTL) {
			continue
		}
		for i, tc := range g.conns {
			if i < len(slotCounts) && tc.id == cid {
				slotCounts[i]++
				break
			}
		}
	}
	bestIdx := 0
	bestScore := uint64(1<<63 - 1)
	for i, tc := range g.conns {
		bulk := tc.laneStats.recentBulkBytes(nowNano)
		flows := 0
		if i < len(slotCounts) {
			flows = slotCounts[i]
		}
		waiting := max(0, int(tc.writersWaiting.Load()))
		score := bulk + uint64(flows)*(1<<20) + uint64(waiting)*(8<<20)
		if score < bestScore {
			bestScore = score
			bestIdx = i
			if score == 0 {
				break
			}
		}
	}
	return g.conns[bestIdx]
}

func (g *peerLaneGroup) allBulkLanesSaturatedLocked(nowNano int64) bool {
	if len(g.conns) < 2 {
		return true
	}
	fast := g.pickFastConnLocked(nowNano)
	var slotCounts [MaxPeerStreamLanes]int
	for slot := 1; slot < len(g.slots); slot++ {
		cid := g.slots[slot].connID
		if cid == 0 || nowNano-g.slots[slot].lastSeenNano > int64(flowActiveTTL) {
			continue
		}
		for i, tc := range g.conns {
			if i < len(slotCounts) && tc.id == cid {
				slotCounts[i]++
				break
			}
		}
	}
	bulkChecked := 0
	for i, tc := range g.conns {
		if tc == fast {
			continue
		}
		bulkChecked++
		flows := 0
		if i < len(slotCounts) {
			flows = slotCounts[i]
		}
		bulk := tc.laneStats.recentBulkBytes(nowNano)
		busy := (flows > 0 && bulk >= laneBusyThreshold) || bulk >= laneSaturatedThreshold || tc.writersWaiting.Load() > 0
		if !busy {
			return false
		}
	}
	return bulkChecked > 0
}

// chooseLaneLocked selects the stream lane for (priority, flowSlot) and reports
// whether an asynchronous background dial should be launched to scale the pool.
func (d *TCPDriver) chooseLaneLocked(g *peerLaneGroup, priority bool, flowSlot uint8, nowNano int64) (chosen *tcpPeerConn, dialAddr string) {
	if len(g.conns) == 0 {
		return nil, ""
	}
	fast := g.pickFastConnLocked(nowNano)
	if priority || flowSlot == 0 || int(flowSlot) >= len(g.slots) {
		return fast, ""
	}

	var activeFlows [MaxPeerStreamLanes]int
	for s := 1; s < len(g.slots); s++ {
		pin := g.slots[s]
		if pin.connID == 0 || nowNano-pin.lastSeenNano > int64(flowActiveTTL) {
			continue
		}
		for i, tc := range g.conns {
			if i < len(activeFlows) && tc.id == pin.connID {
				activeFlows[i]++
				break
			}
		}
	}

	findIdleBulk := func() *tcpPeerConn {
		if len(g.conns) < 2 {
			return nil
		}
		for i, tc := range g.conns {
			if tc == fast {
				continue
			}
			flows := 0
			if i < len(activeFlows) {
				flows = activeFlows[i]
			}
			if flows == 0 && tc.laneStats.recentBulkBytes(nowNano) < laneBusyThreshold && tc.writersWaiting.Load() == 0 {
				return tc
			}
		}
		return nil
	}

	pin := g.slots[flowSlot]
	if pin.connID != 0 && nowNano-pin.lastSeenNano <= int64(flowPinTTL) {
		existingIdx := -1
		var existing *tcpPeerConn
		for i, tc := range g.conns {
			if tc.id == pin.connID {
				existingIdx = i
				existing = tc
				break
			}
		}
		if existing != nil {
			if pin.sharedInitial {
				if idle := findIdleBulk(); idle != nil && idle.id != existing.id {
					g.slots[flowSlot] = pinnedFlowSlot{connID: idle.id, lastSeenNano: nowNano, sharedInitial: false}
					return idle, ""
				}
			}
			pin.lastSeenNano = nowNano
			g.slots[flowSlot] = pin
			total := len(g.conns) + g.inflightDial
			if g.dialAddr != "" && total < MaxPeerStreamLanes {
				crowded := pin.sharedInitial && existingIdx >= 0 && existingIdx < len(activeFlows) && activeFlows[existingIdx] > 1
				needSecond := total == 1 && existing.laneStats.recentBulkBytes(nowNano) >= laneWarmBulkThreshold
				if needSecond || (crowded && (total < SoftPeerStreamLanes || g.allBulkLanesSaturatedLocked(nowNano))) {
					if d.reserveExtraDialSlot(g, nowNano) {
						return existing, g.dialAddr
					}
				}
			}
			return existing, ""
		}
	}

	if idle := findIdleBulk(); idle != nil {
		g.slots[flowSlot] = pinnedFlowSlot{connID: idle.id, lastSeenNano: nowNano}
		return idle, ""
	}

	total := len(g.conns) + g.inflightDial
	wantDial := false
	if g.dialAddr != "" && total < MaxPeerStreamLanes {
		if total == 1 {
			only := g.conns[0]
			if activeFlows[0] > 0 || only.laneStats.recentBulkBytes(nowNano) >= laneWarmBulkThreshold {
				wantDial = true
			}
		} else if total < SoftPeerStreamLanes {
			wantDial = true
		} else if g.allBulkLanesSaturatedLocked(nowNano) {
			wantDial = true
		}
	}
	if wantDial && d.reserveExtraDialSlot(g, nowNano) {
		dialAddr = g.dialAddr
	}

	if len(g.conns) == 1 {
		only := g.conns[0]
		shared := activeFlows[0] > 0 || only.laneStats.recentBulkBytes(nowNano) >= laneWarmBulkThreshold
		g.slots[flowSlot] = pinnedFlowSlot{connID: only.id, lastSeenNano: nowNano, sharedInitial: shared}
		return only, dialAddr
	}

	bestIdx := -1
	bestLoad := uint64(1<<63 - 1)
	for i, tc := range g.conns {
		if tc == fast {
			continue
		}
		flows := 0
		if i < len(activeFlows) {
			flows = activeFlows[i]
		}
		waiting := max(0, int(tc.writersWaiting.Load()))
		load := tc.laneStats.recentBulkBytes(nowNano) + uint64(flows)*(256<<10) + uint64(waiting)*(2<<20)
		if bestIdx == -1 || load < bestLoad {
			bestLoad = load
			bestIdx = i
		}
	}
	if bestIdx < 0 {
		bestIdx = 0
	}
	chosen = g.conns[bestIdx]
	alreadyOccupied := bestIdx < len(activeFlows) && activeFlows[bestIdx] > 0
	shared := alreadyOccupied || dialAddr != "" || g.inflightDial > 0
	g.slots[flowSlot] = pinnedFlowSlot{connID: chosen.id, lastSeenNano: nowNano, sharedInitial: shared}
	return chosen, dialAddr
}
