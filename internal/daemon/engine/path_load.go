package engine

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

const pathLoadRequest = "path-load-1"

// Each maintenance round budgets at most one active peer, with one fixed
// burst per supported protocol. Oldest-tested peers take precedence.
func (e *Engine) schedulePathLoadProbe(ctx context.Context, peers []types.PublicKey) {
	var selected *peerRuntime
	var endpoints []types.Endpoint
	for _, peer := range peers {
		pr := e.getPeerRuntime(peer)
		if pr == nil {
			continue
		}
		total := pr.txBytes.Load() + pr.rxBytes.Load()
		previous := pr.lastLoadTraffic
		pr.lastLoadTraffic = total
		if e.fixedPeerTransport(pr) != "" || total < previous || total-previous < transport.PathLoadDemandBytes ||
			(selected != nil && !pr.lastLoadProbe.Before(selected.lastLoadProbe)) {
			continue
		}
		if candidates := e.selector.LoadProbeEndpoints(peer); len(candidates) >= 2 {
			selected, endpoints = pr, candidates
		}
	}
	if selected == nil {
		return
	}
	selected.lastLoadProbe = time.Now()
	go func() {
		for _, ep := range endpoints {
			if ctx.Err() != nil || e.getPeerRuntime(selected.nodeKey) != selected {
				return
			}
			probeCtx, cancel := context.WithTimeout(ctx, transport.PathLoadTimeout)
			e.sendPathLoad(probeCtx, selected.nodeKey, ep)
			// Leave the path's receive window clear of the next candidate's burst.
			<-probeCtx.Done()
			cancel()
		}
	}()
}

func (e *Engine) sendPathLoad(ctx context.Context, peer types.PublicKey, ep types.Endpoint) {
	ep, ok := e.selector.SanitizeEndpoint(ep)
	if !ok || !e.hub.HasProto(ep.Proto) || (e.disableUDP && ep.Proto.UsesUDP()) {
		return
	}
	local := e.cryptoMgr.LocalPublicKey()
	id, stamp := cryptoRandUint64(), time.Now().UnixNano()
	var frames [protocol.PathLoadFrames][]byte
	for i := range frames {
		frame := protocol.PathLoadFrame{Sender: local, ID: id, SentAt: stamp, Index: uint8(i)}
		pkt, err := protocol.EncodePathLoadFrame(frame, peer, e.cryptoMgr.SignControl)
		if err != nil {
			return
		}
		frames[i] = pkt
	}
	ping, err := e.buildAuthProbe(protocol.PacketPing, peer, id, stamp, pathLoadRequest)
	if err != nil || !e.selector.BeginPathLoad(peer, ep, id) {
		return
	}
	sent, err := e.sendSanitizedPeerBatch(ctx, ep, frames[:])
	if err == nil && sent == len(frames) {
		_ = e.sendPeerPacket(ctx, ep, ping)
	}
}

func (e *Engine) handlePathLoadFrame(pkt []byte, ep types.Endpoint) {
	frame, ok := protocol.DecodePathLoadFrame(pkt, e.cryptoMgr.VerifyControl)
	if !ok || e.getPeerRuntime(frame.Sender) == nil || !e.pinnedPeerRelay(frame.Sender).IsZero() {
		return
	}
	age := time.Since(time.Unix(0, frame.SentAt))
	if age >= -30*time.Second && age <= 30*time.Second {
		e.selector.RecordPathLoadFrame(frame.Sender, ep, frame)
	}
}

func (e *Engine) replyPathLoad(ep types.Endpoint, peer types.PublicKey, id uint64, stamp int64) {
	count, span := e.selector.PathLoadReport(peer, ep, id)
	observation := pathLoadRequest + "|" + strconv.Itoa(count) + "|" + strconv.FormatInt(span.Microseconds(), 10)
	pong, err := e.buildAuthProbe(protocol.PacketPong, peer, id, stamp, observation)
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), transport.PathLoadTimeout)
		defer cancel()
		_ = e.sendPeerPacket(ctx, ep, pong)
	}
}

func decodePathLoadReport(observation string) (int, time.Duration, bool) {
	kind, payload, ok := strings.Cut(observation, "|")
	if !ok || kind != pathLoadRequest {
		return 0, 0, false
	}
	n, micros, ok := strings.Cut(payload, "|")
	count, countErr := strconv.Atoi(n)
	span, spanErr := strconv.ParseUint(micros, 10, 31)
	return count, time.Duration(span) * time.Microsecond, ok && countErr == nil && spanErr == nil
}
