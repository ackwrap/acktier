package engine

import (
	"context"
	"crypto/rand"
	"sync"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	meshCircuitLease       = 3 * time.Second
	meshCircuitRenewBefore = 2 * time.Second
	meshCircuitRetryAfter  = time.Second
	meshCircuitLimit       = 4096
	meshCircuitsPerPeer    = 256
)

type meshCircuitKey struct {
	peer   types.PublicKey
	route  protocol.MeshCircuitRoute
	ep     types.Endpoint
	connID uint64
}

type meshCircuitIn struct {
	key         meshCircuitKey
	next        types.PublicKey
	nextEP      types.Endpoint
	forcedProto types.TransportProto
	remCount    uint8
	remHops     [protocol.MaxSourceRouteHops]protocol.MeshRouteHop
	expires     time.Time
	openedAt    int64
}

func (in *meshCircuitIn) setRemainingRoute(route []protocol.MeshRouteHop) {
	n := min(len(route), protocol.MaxSourceRouteHops)
	in.remCount = uint8(n)
	in.remHops = [protocol.MaxSourceRouteHops]protocol.MeshRouteHop{}
	for i := range n {
		in.remHops[i] = route[i]
	}
}

func (in meshCircuitIn) remainingRoute() []protocol.MeshRouteHop {
	if in.remCount == 0 || int(in.remCount) > len(in.remHops) {
		return nil
	}
	out := make([]protocol.MeshRouteHop, in.remCount)
	copy(out, in.remHops[:in.remCount])
	return out
}

type meshCircuitOut struct {
	id          protocol.MeshCircuitID
	expires     time.Time
	request     [16]byte
	requestedAt time.Time
	challenge   protocol.MeshCircuitID
}

type meshCircuitChallenge struct {
	id      protocol.MeshCircuitID
	nonce   [16]byte
	sentAt  int64
	expires time.Time
}

type meshCircuits struct {
	mu        sync.RWMutex
	in        map[protocol.MeshCircuitID]meshCircuitIn
	byKey     map[meshCircuitKey]protocol.MeshCircuitID
	pending   map[meshCircuitKey]meshCircuitChallenge
	perPeer   map[types.PublicKey]int // inbound bindings and outstanding challenges
	out       map[meshCircuitKey]meshCircuitOut
	lastSweep time.Time
}

func (c *meshCircuits) sweepLocked(now time.Time) {
	if now.Sub(c.lastSweep) < time.Second {
		return
	}
	c.lastSweep = now
	for id, in := range c.in {
		if !now.Before(in.expires) {
			c.removeInLocked(id, in.key)
		}
	}
	for key, pending := range c.pending {
		if !now.Before(pending.expires) {
			c.removePendingLocked(key)
		}
	}
	for key, out := range c.out {
		if !now.Before(out.expires) && now.Sub(out.requestedAt) >= meshCircuitLease {
			delete(c.out, key)
		}
	}
}

func (c *meshCircuits) removeInLocked(id protocol.MeshCircuitID, key meshCircuitKey) {
	delete(c.in, id)
	delete(c.byKey, key)
	c.releasePeerSlotLocked(key.peer)
}

func (c *meshCircuits) removePendingLocked(key meshCircuitKey) {
	delete(c.pending, key)
	c.releasePeerSlotLocked(key.peer)
}

func (c *meshCircuits) releasePeerSlotLocked(peer types.PublicKey) {
	if c.perPeer[peer]--; c.perPeer[peer] == 0 {
		delete(c.perPeer, peer)
	}
}

func (c *meshCircuits) removePeer(peer types.PublicKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, in := range c.in {
		if in.key.involves(peer) || in.next == peer {
			c.removeInLocked(id, in.key)
		}
	}
	for key := range c.pending {
		if key.involves(peer) {
			c.removePendingLocked(key)
		}
	}
	for key := range c.out {
		if key.involves(peer) {
			delete(c.out, key)
		}
	}
}

func (k meshCircuitKey) involves(peer types.PublicKey) bool {
	return k.peer == peer || k.route.Source == peer || k.route.Target == peer
}

func (c *meshCircuits) reset() {
	c.mu.Lock()
	c.in, c.byKey, c.pending, c.perPeer, c.out = nil, nil, nil, nil, nil
	c.lastSweep = time.Time{}
	c.mu.Unlock()
}

func (c *meshCircuits) receive(id protocol.MeshCircuitID, ep types.Endpoint, connID uint64, now time.Time) (meshCircuitIn, bool) {
	c.mu.RLock()
	in, ok := c.in[id]
	c.mu.RUnlock()
	ep.IsLAN = false
	return in, ok && in.key.ep == ep && in.key.connID == connID && now.Before(in.expires)
}

func (c *meshCircuits) accept(in meshCircuitIn, setup protocol.MeshCircuitSetup, now time.Time) (protocol.MeshCircuitPhase, protocol.MeshCircuitID) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sweepLocked(now)
	var zero protocol.MeshCircuitID
	key := in.key
	oldID := c.byKey[key]
	old := c.in[oldID]
	if oldID != zero && old.openedAt >= in.openedAt {
		return 0, zero // replayed or reordered setup must not extend a binding
	}
	if setup.Phase == protocol.MeshCircuitOpen {
		if oldID != zero && setup.ID == oldID && now.Before(old.expires) &&
			old.next == in.next && old.nextEP == in.nextEP &&
			old.forcedProto == in.forcedProto && old.remCount == in.remCount && old.remHops == in.remHops {
			c.in[oldID] = in
			return protocol.MeshCircuitReady, oldID
		}
		if pending, ok := c.pending[key]; ok {
			if now.Before(pending.expires) && pending.sentAt >= setup.SentAt {
				return 0, zero
			}
			c.removePendingLocked(key)
		}
		if len(c.in)+len(c.pending) >= meshCircuitLimit || c.perPeer[key.peer] >= meshCircuitsPerPeer {
			return 0, zero
		}
		if c.pending == nil {
			c.pending = make(map[meshCircuitKey]meshCircuitChallenge)
		}
		if c.perPeer == nil {
			c.perPeer = make(map[types.PublicKey]int)
		}
		var id protocol.MeshCircuitID
		rand.Read(id[:])
		if id == zero {
			return 0, zero
		}
		c.pending[key] = meshCircuitChallenge{id: id, nonce: setup.Nonce, sentAt: setup.SentAt, expires: now.Add(meshCircuitLease)}
		c.perPeer[key.peer]++
		return protocol.MeshCircuitChallenge, id
	}

	pending, ok := c.pending[key]
	if !ok || pending.id != setup.ID || pending.nonce != setup.Nonce || pending.sentAt != setup.SentAt ||
		!now.Before(pending.expires) {
		return 0, zero
	}
	c.removePendingLocked(key)
	if _, used := c.in[pending.id]; used {
		return 0, zero
	}
	if oldID != zero {
		c.removeInLocked(oldID, key)
	}
	if c.in == nil {
		c.in = make(map[protocol.MeshCircuitID]meshCircuitIn)
		c.byKey = make(map[meshCircuitKey]protocol.MeshCircuitID)
	}
	c.in[pending.id] = in
	c.byKey[key] = pending.id
	c.perPeer[key.peer]++
	return protocol.MeshCircuitReady, pending.id
}

func (o meshCircuitOut) needsRequest(now time.Time) bool {
	if o.request != ([16]byte{}) && now.Sub(o.requestedAt) < meshCircuitLease {
		return false
	}
	return o.expires.Sub(now) <= meshCircuitRenewBefore && now.Sub(o.requestedAt) >= meshCircuitRetryAfter
}

func (c *meshCircuits) outgoing(key meshCircuitKey, now time.Time) (protocol.MeshCircuitID, [16]byte) {
	id, _, nonce := c.outgoingWithExpiry(key, now)
	return id, nonce
}

func (c *meshCircuits) outgoingWithExpiry(key meshCircuitKey, now time.Time) (protocol.MeshCircuitID, time.Time, [16]byte) {
	c.mu.RLock()
	out := c.out[key]
	c.mu.RUnlock()
	var nonce [16]byte
	if out.needsRequest(now) {
		c.mu.Lock()
		c.sweepLocked(now)
		out = c.out[key]
		if out.needsRequest(now) && (len(c.out) < meshCircuitLimit || !out.requestedAt.IsZero()) {
			rand.Read(nonce[:])
			out.requestedAt, out.request, out.challenge = now, nonce, protocol.MeshCircuitID{}
			if c.out == nil {
				c.out = make(map[meshCircuitKey]meshCircuitOut)
			}
			c.out[key] = out
		}
		c.mu.Unlock()
	}
	if now.Before(out.expires) {
		return out.id, out.expires, nonce
	}
	return protocol.MeshCircuitID{}, time.Time{}, nonce
}

// validOutgoing returns the currently valid outbound circuit ID and expiry
// without initiating a new setup/renewal handshake.
func (c *meshCircuits) validOutgoing(key meshCircuitKey, now time.Time) (protocol.MeshCircuitID, time.Time) {
	c.mu.RLock()
	out := c.out[key]
	c.mu.RUnlock()
	if now.Before(out.expires) {
		return out.id, out.expires
	}
	return protocol.MeshCircuitID{}, time.Time{}
}

func (c *meshCircuits) handleReply(key meshCircuitKey, reply protocol.MeshCircuitSetup, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	out, ok := c.out[key]
	expiry := out.requestedAt.Add(meshCircuitLease)
	if !ok || out.request != reply.Nonce || out.requestedAt.UnixNano() != reply.SentAt || !now.Before(expiry) {
		return false
	}
	if reply.Phase == protocol.MeshCircuitChallenge {
		if out.challenge != (protocol.MeshCircuitID{}) {
			return false
		}
		out.challenge = reply.ID
		c.out[key] = out
		return true // caller sends Confirm; data cannot use the challenge ID
	}
	if out.challenge != (protocol.MeshCircuitID{}) {
		if reply.ID != out.challenge {
			return false
		}
	} else if reply.ID != out.id {
		return false // a new ID can only become active after our Confirm
	}
	out.id, out.expires, out.request = reply.ID, expiry, [16]byte{}
	c.out[key] = out
	return false
}

func isPlainMeshTransport(proto types.TransportProto) bool {
	return proto == types.ProtoUDP || proto == types.ProtoTCP
}

func meshCircuitCarriesData(inner []byte, source types.PublicKey) bool {
	pType, _, _, err := protocol.ParseHeader(inner)
	return err == nil && pType == protocol.PacketData && len(inner) >= protocol.DataHeaderSize+16 &&
		[8]byte(inner[4:12]) == [8]byte(source[:8])
}

func (e *Engine) encodeMeshCircuit(dst []byte, next types.PublicKey, ep types.Endpoint, frame protocol.MeshForward) ([]byte, uint64, error) {
	return e.encodeMeshCircuitOnConn(dst, next, ep, 0, frame)
}

func (e *Engine) encodeMeshCircuitOnConn(dst []byte, next types.PublicKey, ep types.Endpoint, connID uint64, frame protocol.MeshForward) ([]byte, uint64, error) {
	if !isPlainMeshTransport(ep.Proto) || !meshCircuitCarriesData(frame.Inner, frame.Source) {
		return nil, 0, nil
	}
	if e.getPeerRuntime(next) == nil {
		return nil, 0, nil
	}
	if ep.Proto == types.ProtoTCP {
		if connID == 0 {
			connID = e.hub.TCPConnectionID(ep)
		}
		if connID == 0 {
			return nil, 0, nil
		}
	} else {
		connID = 0
	}
	ep.IsLAN = false
	circuitRoute := protocol.NewMeshCircuitRoute(frame.Source, frame.Target, frame.TTL, frame.Route, frame.Return...)
	circuitRoute.StrictReturn = frame.StrictReturn
	key := meshCircuitKey{
		peer: next, ep: ep, connID: connID,
		route: circuitRoute,
	}
	now := time.Now()
	id, nonce := e.meshCircuits.outgoing(key, now)
	if nonce != ([16]byte{}) {
		e.sendMeshCircuitSetup(key, protocol.MeshCircuitSetup{
			MeshCircuitRoute: key.route, Sender: e.cryptoMgr.LocalPublicKey(), SentAt: now.UnixNano(), Nonce: nonce,
			ID: id,
		})
		id, _ = e.meshCircuits.validOutgoing(key, time.Now())
	}
	if id == (protocol.MeshCircuitID{}) {
		return nil, 0, nil
	}
	wire, err := e.encodeMeshCircuitDataFrame(dst, next, id, time.Now().Unix(), frame.Inner, e.getPeerRuntime(next))
	return wire, connID, err
}

func (e *Engine) encodeMeshCircuitDataFrame(
	dst []byte, next types.PublicKey, id protocol.MeshCircuitID, sentAt int64, inner []byte, pr *peerRuntime,
) ([]byte, error) {
	if pr != nil && pr.meshFastTxReady.Load() {
		if wire, err := e.cryptoMgr.EncodeMeshCircuitData(dst, next, id, sentAt, inner); wire != nil || err != nil {
			return wire, err
		}
	}
	seq := e.meshSeq.Add(1)
	return protocol.EncodeMeshCircuitDataInto(dst, id, sentAt, seq, inner, next, e.cryptoMgr.SignMeshHop)
}

func (e *Engine) verifyMeshCircuitDataFrame(sender types.PublicKey, cd protocol.MeshCircuitDataFrame) bool {
	switch cd.Flags {
	case protocol.MeshCircuitAuthGMAC:
		return e.cryptoMgr.VerifyMeshGMAC(sender, cd.SentAt, cd.Sequence, cd.Signed, cd.Tag)
	case protocol.MeshCircuitAuthHop:
		return e.cryptoMgr.VerifyMeshHop(sender, cd.Signed, cd.Tag) &&
			e.cryptoMgr.AcceptMeshHop(sender, cd.SentAt, cd.Sequence)
	default:
		return false
	}
}

func (e *Engine) sendMeshCircuitSetup(key meshCircuitKey, setup protocol.MeshCircuitSetup) {
	pkt, err := protocol.EncodeMeshCircuitSetup(setup, key.peer, e.cryptoMgr.SignMeshHop)
	if err != nil {
		return
	}
	if key.connID != 0 {
		ctx, cancel := context.WithTimeout(context.Background(), meshCircuitRetryAfter)
		defer cancel()
		_, _ = e.sendBoundPeerBatch(ctx, key.ep, key.connID, key.peer, [][]byte{pkt})
		return
	}
	_ = e.sendPeerPacket(context.Background(), key.ep, pkt)
}

func (e *Engine) handleMeshCircuitSetup(pkt []byte, ep types.Endpoint, connID uint64) {
	if !isPlainMeshTransport(ep.Proto) || ep.Addr == "" || (ep.Proto == types.ProtoTCP && connID == 0) {
		return
	}
	setup, err := protocol.DecodeMeshCircuitSetup(pkt, e.cryptoMgr.VerifyMeshHop)
	if err != nil {
		return
	}
	ep.IsLAN = false
	key := meshCircuitKey{peer: setup.Sender, route: setup.MeshCircuitRoute, ep: ep, connID: connID}
	now := time.Now()
	local := e.cryptoMgr.LocalPublicKey()
	if setup.Phase == protocol.MeshCircuitChallenge || setup.Phase == protocol.MeshCircuitReady {
		if e.meshCircuits.handleReply(key, setup, now) {
			setup.Phase, setup.Sender = protocol.MeshCircuitConfirm, local
			e.sendMeshCircuitSetup(key, setup)
		}
		return
	}
	if age := now.Sub(time.Unix(0, setup.SentAt)); age > 30*time.Second || age < -30*time.Second {
		return
	}
	if setup.TTL == protocol.DefaultHopTTL && setup.Source != setup.Sender {
		return
	}
	in := meshCircuitIn{key: key, expires: now.Add(meshCircuitLease), openedAt: setup.SentAt}
	if setup.Target != local {
		if setup.TTL <= 1 || !e.effectiveCanRelay() {
			return
		}
		next, nextEP, remRoute, forcedProto, ok := e.advanceMeshHop(protocol.MeshForward{
			Previous: setup.Sender, Source: setup.Source, Target: setup.Target,
			TTL: setup.TTL - 1, Route: setup.SourceRoute(),
		})
		if !ok {
			return
		}
		in.next, in.nextEP, in.forcedProto = next, nextEP, forcedProto
		in.setRemainingRoute(remRoute)
	}

	// Install against the current signed membership. Revocation removes the
	// binding and a concurrent NetMap cannot race this check and publication.
	e.mu.RLock()
	if !e.isRunning() || e.peersByKey[setup.Sender] == nil || e.peersByKey[setup.Source] == nil ||
		(setup.Target != local && (e.peersByKey[setup.Target] == nil || e.peersByKey[in.next] == nil)) {
		e.mu.RUnlock()
		return
	}
	phase, id := e.meshCircuits.accept(in, setup, now)
	e.mu.RUnlock()
	if id != (protocol.MeshCircuitID{}) {
		if phase == protocol.MeshCircuitReady {
			e.authenticateInboundStream(ep, connID, setup.Sender)
		}
		setup.Phase, setup.ID, setup.Sender = phase, id, local
		e.sendMeshCircuitSetup(key, setup)
	}
}
