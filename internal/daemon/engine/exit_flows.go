package engine

import (
	"net/netip"
	"sync"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/flowtrack"
	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/pkg/types"
)

type exitFlowKey struct {
	proto   uint8
	extIP   netip.Addr
	extPort uint16
	locIP   netip.Addr
	locPort uint16
}

type exitFlowTracker struct {
	mu    sync.RWMutex
	peer  types.PublicKey
	flows flowtrack.Table[exitFlowKey, struct{}]
}

func (et *exitFlowTracker) Reset() {
	et.SetPeer(types.PublicKey{})
}

func (et *exitFlowTracker) SetPeer(peer types.PublicKey) {
	et.mu.Lock()
	defer et.mu.Unlock()
	if et.peer != peer {
		et.flows.Reset()
		et.peer = peer
	}
}

func (et *exitFlowTracker) RecordOutbound(peer types.PublicKey, raw []byte) {
	pkt, err := pktutil.Parse(raw)
	if err != nil {
		return
	}
	key, ok := exitPacketKey(pkt, false)
	if !ok {
		return
	}
	now := time.Now()
	et.mu.RLock()
	hit, refresh := et.flows.MatchFast(key, now, true)
	same := peer == et.peer
	et.mu.RUnlock()
	if !same || hit && !refresh {
		return
	}
	et.mu.Lock()
	defer et.mu.Unlock()
	if peer == et.peer && !peer.IsZero() {
		et.flows.Record(key, struct{}{}, time.Now(), flowtrack.IdleTimeout(pkt.Proto))
	}
}

func (et *exitFlowTracker) MatchInbound(peer types.PublicKey, pkt pktutil.ParsedPacket) bool {
	quote, related := pkt.ICMPErrorQuote()
	if related {
		pkt = quote
	}
	key, ok := exitPacketKey(pkt, !related)
	if !ok {
		return false
	}
	now := time.Now()
	et.mu.RLock()
	hit, refresh := et.flows.MatchFast(key, now, !related)
	same := peer == et.peer
	et.mu.RUnlock()
	if !same || !refresh {
		return same && hit
	}
	et.mu.Lock()
	defer et.mu.Unlock()
	return peer == et.peer && et.flows.Match(key, time.Now(), !related)
}

func exitPacketKey(pkt pktutil.ParsedPacket, reply bool) (exitFlowKey, bool) {
	key := exitFlowKey{
		proto: pkt.Proto, extIP: pkt.DstIP, extPort: pkt.DstPort,
		locIP: pkt.SrcIP, locPort: pkt.SrcPort,
	}
	if reply {
		key.extIP, key.locIP = key.locIP, key.extIP
		key.extPort, key.locPort = key.locPort, key.extPort
	}
	if pkt.Proto == pktutil.ProtoTCP || pkt.Proto == pktutil.ProtoUDP || pkt.Proto == pktutil.ProtoGRE {
		return key, true
	}
	if (reply && pkt.IsEchoReply()) || (!reply && pkt.IsEchoRequest()) {
		key.extPort, key.locPort = pkt.ICMPID, pkt.ICMPSeq
		return key, true
	}
	return exitFlowKey{}, false
}
