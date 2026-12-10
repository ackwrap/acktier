package engine

import (
	"context"
	"hash/maphash"
	"net/netip"
	"sync"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	maxPeerTCPFlows = 128
	tcpFlowIdle     = 5 * time.Second
)

type tcpFlowTuple struct {
	src, dst         netip.Addr
	srcPort, dstPort uint16
}

var tcpFlowSeed = maphash.MakeSeed()

func tcpFlowHash(pkt pktutil.ParsedPacket) uint64 {
	if pkt.Proto != pktutil.ProtoTCP {
		return 0
	}
	flow := tcpFlowTuple{src: pkt.SrcIP, dst: pkt.DstIP, srcPort: pkt.SrcPort, dstPort: pkt.DstPort}
	return max(maphash.Comparable(tcpFlowSeed, flow), 1)
}

type tcpFlowPath struct {
	connID   uint64
	lastUsed time.Time
}

type tcpFlowTable struct {
	mu        sync.Mutex
	active    map[uint64]tcpFlowPath
	nextSweep time.Time
}

// observe tracks concurrent inner TCP flows even before a second path qualifies.
func (t *tcpFlowTable) observe(hashes []uint64, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !now.Before(t.nextSweep) {
		for hash, path := range t.active {
			if now.Sub(path.lastUsed) >= tcpFlowIdle {
				delete(t.active, hash)
			}
		}
		t.nextSweep = now.Add(time.Second)
	}
	hasTCP := false
	var previous uint64
	for _, hash := range hashes {
		if hash == 0 || hash == previous {
			continue
		}
		previous = hash
		hasTCP = true
		path, exists := t.active[hash]
		if !exists && len(t.active) >= maxPeerTCPFlows {
			continue
		}
		if t.active == nil {
			t.active = make(map[uint64]tcpFlowPath)
		}
		path.lastUsed = now
		t.active[hash] = path
	}
	return hasTCP && len(t.active) > 1
}

func (t *tcpFlowTable) rememberPrimary(primaryID uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.active) == 1 {
		for hash, path := range t.active {
			path.connID = primaryID
			t.active[hash] = path
		}
	}
}

func (t *tcpFlowTable) lane(hash uint64, paths [2]transport.TCPPath, primary int) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	pinned, tracked := t.active[hash]
	if !tracked {
		// Keep existing affinities intact when the table is full.
		return int(hash & 1)
	}
	for i, path := range paths {
		if pinned.connID == path.ConnID {
			return i
		}
	}

	var active [2]int
	for _, path := range t.active {
		switch path.connID {
		case paths[0].ConnID:
			active[0]++
		case paths[1].ConnID:
			active[1]++
		}
	}
	lane := primary
	if other := 1 - primary; active[other] < active[primary] {
		lane = other
	}
	pinned.connID = paths[lane].ConnID
	t.active[hash] = pinned
	return lane
}

// sendTCPFlowBatch uses only existing streams authenticated by probe replies.
// Keep the burst bounded by the same TUN batch size so neither stream owns a
// separate queue or can bypass the ordinary routing and session checks.
func (e *Engine) sendTCPFlowBatch(pr *peerRuntime, primary types.Endpoint, pkts [][]byte, flows []uint64, now time.Time, concurrent bool) bool {
	pair, ok := e.selector.TCPPathPair(pr.nodeKey, primary)
	if !ok || !e.hub.CanReuseTCPPaths(pair, now) {
		return false
	}
	primaryIndex := 0
	if pair[1].Endpoint.Addr == primary.Addr {
		primaryIndex = 1
	}
	if !concurrent {
		pr.tcpFlows.rememberPrimary(pair[primaryIndex].ConnID)
		return false
	}
	var scratch [2][maxOutboundBatch][]byte
	groups := [2][][]byte{scratch[0][:0], scratch[1][:0]}
	previous, lane := uint64(0), primaryIndex
	for i, pkt := range pkts {
		flow := flows[i]
		if flow != previous {
			lane = primaryIndex
			if flow != 0 {
				lane = pr.tcpFlows.lane(flow, pair, primaryIndex)
			}
			previous = flow
		}
		groups[lane] = append(groups[lane], pkt)
	}
	ctx, cancel := context.WithTimeout(context.Background(), outboundPeerWriteTimeout)
	defer cancel()
	var remaining [maxOutboundBatch][]byte
	retry := remaining[:0]
	for i, group := range groups {
		if len(group) == 0 {
			continue
		}
		if p := e.manualPeerTransport(pr.nodeKey); !e.isRunning() || (p != "" && p != types.ProtoTCP) {
			return true
		}
		if ctx.Err() != nil {
			retry = append(retry, group...)
			continue
		}
		path := pair[i]
		sent, err := e.sendBoundPeerBatch(ctx, path.Endpoint, path.ConnID, pr.nodeKey, group)
		e.recordDirectSent(pr.nodeKey, path.Endpoint, group[:sent])
		if err != nil {
			if e.selector.RecordTCPConnectionFailure(pr.nodeKey, path) {
				e.probeAfterPathLoss(pr.nodeKey)
			}
			retry = append(retry, group[sent:]...)
		} else if e.selector.RecordTx(pr.nodeKey, path.Endpoint) {
			e.probePeerCandidates(pr.nodeKey, []types.Endpoint{path.Endpoint}, false)
		}
	}
	if len(retry) != 0 && e.getPeerRuntime(pr.nodeKey) == pr {
		decision, endpoint, _, _ := e.selectPathDecision(pr, pr.nodeKey)
		e.sendWireBatchOnPath(ctx, pr, retry, decision, endpoint, false)
	}
	return true
}
