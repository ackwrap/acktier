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

const (
	peerDiagnosticRequest      = "peer-diagnostic"
	peerProbePeriod            = time.Second
	peerProbeReplyTTL          = 15 * time.Second
	peerInboundProbeLimit      = 32
	peerOutboundProbeLimit     = 24
	peerVerificationProbeLimit = 20
	pathDeliveryRequest        = "path-delivery-2"
	pathDeliveryLegacyRequest  = "path-delivery-1"
)

type peerProbeAttempt struct {
	at      time.Time
	measure bool
}

type peerProbeWindow struct {
	attempts [peerOutboundProbeLimit]peerProbeAttempt
	next     int
}

// Allow bursts for discovery, but leave slack below the receiver's limit and
// leave some capacity for measured probes during a diagnostic or punch burst.
func (w *peerProbeWindow) available(now time.Time, measure bool) bool {
	if now.Sub(w.attempts[w.next].at) < peerProbePeriod {
		return false
	}
	if !measure {
		verification := 0
		for _, attempt := range w.attempts {
			if !attempt.measure && now.Sub(attempt.at) < peerProbePeriod {
				verification++
			}
		}
		if verification >= peerVerificationProbeLimit {
			return false
		}
	}
	return true
}

func (w *peerProbeWindow) record(now time.Time, measure bool) {
	w.attempts[w.next] = peerProbeAttempt{at: now, measure: measure}
	w.next = (w.next + 1) % len(w.attempts)
}

func (w *peerProbeWindow) allow(now time.Time, measure bool) bool {
	if !w.available(now, measure) {
		return false
	}
	w.record(now, measure)
	return true
}

func (pr *peerRuntime) allowOutboundPeerProbe(measure bool) bool {
	pr.mu.Lock()
	defer pr.mu.Unlock()
	return pr.outboundProbeWindow.allow(time.Now(), measure)
}

func (e *Engine) sendNewPeerProbe(ctx context.Context, pr *peerRuntime, ep types.Endpoint, measure bool, punch *udpPunchAttempt) {
	probeID := cryptoRandUint64()
	var request string
	if measure {
		request = pathDeliveryRequest
	}
	pkt, err := e.buildAuthProbe(protocol.PacketPing, pr.nodeKey, probeID, time.Now().UnixNano(), request)
	if err == nil {
		e.sendPeerProbe(ctx, pr, ep, probeID, pkt, request, punch)
	}
}

func encodePathDeliveryReport(addr string, report transport.PathDeliveryReport) string {
	if report.Epoch == 0 {
		return addr
	}
	observation := addr + "|" + strconv.FormatUint(report.Epoch, 10) + "|" + strconv.FormatUint(report.Bytes, 10)
	if report.HasSent {
		observation += "|" + strconv.FormatUint(report.Sent, 10)
		if report.Load != (types.PathLoad{}) {
			observation += "|" + strconv.FormatUint(uint64(report.Load.Mbps*1000), 10) +
				"|" + strconv.FormatUint(uint64(report.Load.Loss*10000), 10)
		}
	}
	return observation
}

func decodePathDeliveryReport(observation string) transport.PathDeliveryReport {
	_, values, ok := strings.Cut(observation, "|")
	if !ok {
		return transport.PathDeliveryReport{}
	}
	epochText, rest, ok := strings.Cut(values, "|")
	bytesText, outbound, hasSent := strings.Cut(rest, "|")
	epoch, epochErr := strconv.ParseUint(epochText, 10, 64)
	bytes, bytesErr := strconv.ParseUint(bytesText, 10, 64)
	if !ok || epochErr != nil || bytesErr != nil {
		return transport.PathDeliveryReport{}
	}
	report := transport.PathDeliveryReport{Epoch: epoch, Bytes: bytes}
	if hasSent {
		sentText, load, hasLoad := strings.Cut(outbound, "|")
		sent, err := strconv.ParseUint(sentText, 10, 64)
		if err != nil {
			return transport.PathDeliveryReport{}
		}
		report.Sent, report.HasSent = sent, true
		if hasLoad {
			rateText, lossText, ok := strings.Cut(load, "|")
			rate, rateErr := strconv.ParseUint(rateText, 10, 16)
			loss, lossErr := strconv.ParseUint(lossText, 10, 16)
			if ok && rateErr == nil && lossErr == nil && loss <= 10000 {
				report.Load = types.PathLoad{Mbps: float64(rate) / 1000, Loss: float64(loss) / 10000}
			}
		}
	}
	return report
}

func (e *Engine) sendPeerProbe(ctx context.Context, pr *peerRuntime, rawEp types.Endpoint, probeID uint64, pkt []byte, request string, punch *udpPunchAttempt) {
	measure := request == pathDeliveryRequest
	if ctx.Err() != nil || !e.isRunning() || !e.pinnedPeerRelay(pr.nodeKey).IsZero() {
		return
	}
	ep, ok := e.selector.SanitizeEndpoint(rawEp)
	if !ok || (ep.Proto.UsesUDP() && e.disableUDP) || !e.hub.HasProto(ep.Proto) {
		return
	}
	now := time.Now()
	pr.mu.Lock()
	if !pr.outboundProbeWindow.available(now, measure) {
		pr.mu.Unlock()
		return
	}
	var reserved bool
	if measure && punch == nil && pr.idleForProbesLocked(now) {
		reserved = e.selector.BeginIdleMeasurement(pr.nodeKey, ep, probeID)
	} else {
		reserved = e.selector.BeginCandidateProbe(pr.nodeKey, ep, probeID, measure, punch != nil)
	}
	if !reserved {
		pr.mu.Unlock()
		return
	}
	pr.outboundProbeWindow.record(now, measure)
	pr.mu.Unlock()
	trackPunch := punch != nil && punch.matches(ep)
	if trackPunch {
		pr.trackUDPPunchProbe(punch, probeID, true)
	}
	start := time.Now()
	var err error
	if request == peerDiagnosticRequest && e.hub.HasPeerLane(ep, pr.nodeKey, 0) {
		_, err = e.sendSanitizedPeerBatchFor(ctx, pr.nodeKey, ep, [][]byte{pkt})
	} else {
		err = e.sendPeerPacket(ctx, ep, pkt)
	}
	e.selector.FinishProbe(pr.nodeKey, ep, probeID, err == nil)
	if trackPunch && err != nil {
		pr.trackUDPPunchProbe(punch, probeID, false)
	}
	if measure && err != nil && time.Since(start) >= time.Second && e.isRunning() {
		e.selector.RecordProbeBackpressure(pr.nodeKey, ep)
	}
}

// Let ordinary replies settle before taking up to two more measurements on a
// clearly degraded path and its measured challenger. Idle scheduling, probe
// budgets, and the selector's normal two-win confirmation still apply.
func (e *Engine) recheckDegradedPaths(ctx context.Context, peers []types.PublicKey) {
	delay := 2 * time.Second
	for range 2 {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		rechecked := false
		for _, peer := range peers {
			if pair, ok := e.selector.DegradedPathChallenger(peer); ok {
				e.probePeerCandidates(peer, pair[:], true)
				rechecked = true
			}
		}
		if !rechecked {
			return
		}
		delay = peerProbePeriod
	}
}
