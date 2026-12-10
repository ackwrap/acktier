package engine

import (
	"context"
	"errors"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

const streamLaneProbe = "acktier-lane/1"
const streamFastLaneProbe = "acktier-lane/1/fast"

func (e *Engine) authenticateInboundStream(srcEp types.Endpoint, connID uint64, peer types.PublicKey) {
	if connID == 0 || srcEp.Addr == "" {
		return
	}
	e.hub.MarkStreamAuthenticated(srcEp, connID)
	e.onStreamLaneReady(peer, srcEp, connID)
}

// Challenge this socket before admitting it to the authenticated return pool.
// Each side proves possession of the peer key on its own connection instance.
func (e *Engine) onStreamLaneReady(peer types.PublicKey, ep types.Endpoint, connID uint64) {
	if peer.IsZero() || connID == 0 || !e.isRunning() {
		return
	}
	cleanEP, ok := e.selector.SanitizeEndpoint(ep)
	if !ok || (e.disableUDP && cleanEP.Proto.UsesUDP()) {
		return
	}
	nonce := e.hub.BeginLaneProbe(cleanEP, connID, peer)
	if nonce == 0 {
		return
	}
	role := streamLaneProbe
	if e.hub.LaneProbeRole(cleanEP, connID) {
		role = streamFastLaneProbe
	}
	pkt, err := e.buildAuthProbe(protocol.PacketPing, peer, nonce, time.Now().UnixNano(), role)
	if err == nil {
		go func() {
			if !e.isRunning() || e.getPeerRuntime(peer) == nil {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = e.hub.SendConnPacket(ctx, cleanEP, connID, pkt)
		}()
	}
}

func (e *Engine) sendMeshBindOnConn(peer types.PublicKey, ep types.Endpoint, connID uint64, isAck bool) {
	if !e.isRunning() || ep.Addr == "" || peer.IsZero() {
		return
	}
	cleanEP, ok := e.selector.SanitizeEndpoint(ep)
	if !ok || (e.disableUDP && cleanEP.Proto.UsesUDP()) {
		return
	}
	salt, ok := e.cryptoMgr.MeshTxSalt(peer)
	if !ok {
		return
	}
	bind := protocol.MeshBind{
		IsAck:    isAck,
		Sender:   e.cryptoMgr.LocalPublicKey(),
		SentAt:   time.Now().UnixNano(),
		Sequence: e.meshSeq.Add(1),
		TxSalt:   salt,
	}
	if _, ekm, ok := e.hub.StreamConnInfoForID(cleanEP, connID); ok {
		bind.HasEKM = true
		bind.EKMProof = protocol.HashMeshBindEKM(ekm)
	}
	pkt, err := protocol.EncodeMeshBind(bind, peer, e.cryptoMgr.SignMeshHop)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = e.hub.SendConnPacket(ctx, cleanEP, connID, pkt)
}

func (e *Engine) sendSanitizedPeerBatchFor(ctx context.Context, peer types.PublicKey, ep types.Endpoint, pkts [][]byte) (int, error) {
	if !e.isRunning() {
		return 0, errors.New("data plane is not authorized")
	}
	cleanEP, ok := e.selector.SanitizeEndpoint(ep)
	if !ok || (e.disableUDP && cleanEP.Proto.UsesUDP()) {
		return 0, errors.New("invalid or disabled peer endpoint")
	}
	if peer.IsZero() {
		return e.hub.SendBatch(ctx, cleanEP, pkts)
	}
	return e.hub.SendPeerBatch(ctx, peer, cleanEP, pkts)
}
