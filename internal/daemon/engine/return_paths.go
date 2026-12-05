package engine

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/flowtrack"
	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/pkg/types"
)

type returnFlowKey struct {
	peer              *peerRuntime
	local, remote     netip.Addr
	localID, remoteID uint16
	proto             uint8
}

type returnFlowPath struct {
	initiated bool
	endpoint  types.Endpoint
}

type returnPathTable struct {
	mu    sync.Mutex
	flows flowtrack.Table[returnFlowKey, returnFlowPath]
}

func (t *returnPathTable) reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.flows.Reset()
}

func returnKey(peer *peerRuntime, pkt pktutil.ParsedPacket, inbound bool) (returnFlowKey, bool) {
	key := returnFlowKey{
		peer: peer, proto: pkt.Proto,
		local: pkt.SrcIP, remote: pkt.DstIP,
		localID: pkt.SrcPort, remoteID: pkt.DstPort,
	}
	if inbound {
		key.local, key.remote = key.remote, key.local
		key.localID, key.remoteID = key.remoteID, key.localID
	}
	switch pkt.Proto {
	case pktutil.ProtoTCP, pktutil.ProtoUDP, pktutil.ProtoGRE:
		return key, true
	case pktutil.ProtoICMPv4, pktutil.ProtoICMPv6:
		key.localID, key.remoteID = pkt.ICMPID, pkt.ICMPSeq
		return key, inbound && pkt.IsEchoRequest() || !inbound && pkt.IsEchoReply()
	default:
		return key, false
	}
}

// Observe only accepted inbound traffic. The initiating side keeps using its
// selector, so a healthy but slower return path cannot freeze its choice.
func (t *returnPathTable) observe(peer *peerRuntime, pkt pktutil.ParsedPacket, ep types.Endpoint) {
	key, ok := returnKey(peer, pkt, true)
	if !ok {
		return
	}
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	if old, ok := t.flows.Lookup(key, now, true); ok && (old.initiated || old.endpoint == ep) {
		return
	}
	t.flows.Record(key, returnFlowPath{endpoint: ep}, now, flowtrack.IdleTimeout(key.proto))
}

func (t *returnPathTable) outbound(peer *peerRuntime, pkt pktutil.ParsedPacket) types.Endpoint {
	key, ok := returnKey(peer, pkt, false)
	if !ok {
		if quoted, quotedOK := pkt.ICMPErrorQuote(); quotedOK {
			key, ok = returnKey(peer, quoted, true)
		}
	}
	if !ok {
		return types.Endpoint{}
	}
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	path, found := t.flows.Lookup(key, now, true)
	if pkt.Proto == pktutil.ProtoTCP && pkt.TCPFlags&(pktutil.TCPFlagSYN|pktutil.TCPFlagACK) == pktutil.TCPFlagSYN {
		// A fresh outgoing connect can reuse an old incoming TCP tuple.
		found = false
	}
	if found {
		return path.endpoint
	}
	switch pkt.Proto {
	case pktutil.ProtoTCP, pktutil.ProtoUDP, pktutil.ProtoGRE:
		t.flows.Record(key, returnFlowPath{initiated: true}, now, flowtrack.IdleTimeout(key.proto))
	}
	return types.Endpoint{}
}

// A direct reply uses a verified endpoint of the received transport. Never
// dial an address learned solely from an inbound data packet.
func (e *Engine) returnEndpoint(pr *peerRuntime, observed types.Endpoint) types.Endpoint {
	if p := e.manualPeerTransport(pr.nodeKey); p != "" && observed.Proto != p {
		return types.Endpoint{}
	}
	if observed.Proto == "" || (e.disableUDP && observed.Proto.UsesUDP()) || !e.hub.HasProto(observed.Proto) {
		return types.Endpoint{}
	}
	if q, ok := e.selector.EndpointQuality(pr.nodeKey, observed); ok {
		return q.Endpoint
	}
	if q, ok := e.selector.BestQualityForProto(pr.nodeKey, observed.Proto); ok {
		return q.Endpoint
	}
	return types.Endpoint{}
}

func (e *Engine) sendDataBatch(pr *peerRuntime, wire [][]byte, flows []uint64, reply types.Endpoint) {
	if reply.Proto == "" || !e.pinnedPeerRelay(pr.nodeKey).IsZero() {
		e.sendWireBatch(pr, wire, flows)
	} else if ep := e.returnEndpoint(pr, reply); ep.Proto != "" {
		e.sendWireBatchOnPath(context.Background(), pr, wire, pathDecisionDirect, ep, true)
	}
}
