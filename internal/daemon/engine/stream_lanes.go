package engine

import (
	"context"
	"errors"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

func (e *Engine) isConnTxBound(ep types.Endpoint, connID uint64, peer types.PublicKey) bool {
	return e.hub.IsStreamConnTxBound(ep, connID, peer)
}

func (e *Engine) authenticateInboundStream(srcEp types.Endpoint, connID uint64, peer types.PublicKey) {
	if connID == 0 || srcEp.Addr == "" {
		return
	}
	e.hub.MarkStreamAuthenticated(srcEp, connID)
	if !peer.IsZero() {
		e.hub.RegisterPeerStream(srcEp, connID, peer, "")
	}
}

// onStreamLaneReady immediately authenticates and channel-binds any newly
// dialed secondary TCP/AnyTLS stream lane so the remote peer (e.g. a transit
// relay or exit node) registers it into its return-path lane pool in 1 RTT.
func (e *Engine) onStreamLaneReady(peer types.PublicKey, ep types.Endpoint, connID uint64) {
	if peer.IsZero() || connID == 0 || !e.isRunning() {
		return
	}
	cleanEP, ok := e.selector.SanitizeEndpoint(ep)
	if !ok || (e.disableUDP && cleanEP.Proto.UsesUDP()) {
		return
	}
	e.sendMeshBindOnConn(peer, cleanEP, connID, false)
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
