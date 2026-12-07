package engine

import (
	"context"
	"time"
)

const (
	handshakeRetryInterval = 800 * time.Millisecond
	warmSessionInterval    = 2 * time.Second
	warmSessionRetry       = 12 * time.Second
	warmSessionBurst       = 4
)

func (e *Engine) startMissingPeerHandshake(pr *peerRuntime, interval time.Duration) []byte {
	pr.mu.Lock()
	shouldInit := time.Since(pr.lastHandshake) > interval
	if shouldInit {
		pr.lastHandshake = time.Now()
	}
	pr.mu.Unlock()

	if !shouldInit {
		return nil
	}
	pkt, err := e.cryptoMgr.InitiateMissingHandshake(pr.nodeKey)
	if err != nil {
		return nil
	}
	return pkt
}

// warmPeerSessions establishes sessions over usable paths before the first
// application packet. Keep this independent of the control heartbeat loop.
func (e *Engine) warmPeerSessions(ctx context.Context) {
	ticker := time.NewTicker(warmSessionInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.warmMissingPeerSessions(ctx)
		}
	}
}

func (e *Engine) warmMissingPeerSessions(ctx context.Context) {
	if !e.isRunning() {
		return
	}
	e.mu.RLock()
	peers := make([]*peerRuntime, 0, len(e.peersByKey))
	for _, pr := range e.peersByKey {
		pr.mu.RLock()
		online := pr.meta.Online
		pr.mu.RUnlock()
		if online {
			peers = append(peers, pr)
		}
	}
	e.mu.RUnlock()

	sent := 0
	for _, pr := range peers {
		if sent == warmSessionBurst || ctx.Err() != nil || !e.isRunning() {
			return
		}
		if pr.sleeping.Load() || e.cryptoMgr.HasActiveSession(pr.nodeKey) {
			continue
		}
		decision, endpoint, _, _ := e.selectPathDecision(pr, pr.nodeKey)
		if decision == pathDecisionNone {
			continue
		}
		pkt := e.startMissingPeerHandshake(pr, warmSessionRetry)
		if pkt == nil || ctx.Err() != nil || !e.isRunning() {
			continue
		}
		sent++
		switch decision {
		case pathDecisionDirect:
			sendCtx, cancel := context.WithTimeout(ctx, warmSessionInterval)
			_ = e.sendPeerPacket(sendCtx, endpoint, pkt)
			cancel()
		case pathDecisionPeerMesh:
			_ = e.sendViaPeerMesh(pr.nodeKey, pkt)
		case pathDecisionCenterRelay:
			_ = e.relayCli.Send(pr.nodeKey, pkt)
		}
	}
}
