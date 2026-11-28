package engine

import (
	"errors"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/crypto"
	"github.com/ackwrap/acktier/internal/daemon/kernelforward"
	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/pkg/types"
)

// acceptInboundData decrypts one independently authenticated frame in place.
// Returns a borrowed IP packet only for local delivery; gateway traffic is handled here.
func (e *Engine) acceptInboundData(pkt []byte, srcEp types.Endpoint, srcMode incomingSource, relaySrc types.PublicKey) []byte {
	peerKey, plainIP, err := e.cryptoMgr.OpenPacketInPlace(pkt)
	return e.acceptDecryptedInboundData(peerKey, plainIP, err, srcEp, srcMode, relaySrc)
}

// acceptInboundDataInto decrypts one independently authenticated frame directly into dst.
func (e *Engine) acceptInboundDataInto(dst, pkt []byte, srcEp types.Endpoint, srcMode incomingSource, relaySrc types.PublicKey) []byte {
	peerKey, plainIP, err := e.cryptoMgr.OpenPacketInto(dst, pkt)
	return e.acceptDecryptedInboundData(peerKey, plainIP, err, srcEp, srcMode, relaySrc)
}

func (e *Engine) acceptDecryptedInboundData(peerKey types.PublicKey, plainIP []byte, err error, srcEp types.Endpoint, srcMode incomingSource, relaySrc types.PublicKey) []byte {
	if errors.Is(err, crypto.ErrNoActiveSession) {
		e.recoverMissingPeerSession(peerKey, srcEp, srcMode, relaySrc)
		return nil
	}
	if err != nil || (srcMode != sourceDirect && relaySrc != peerKey) {
		return nil
	}
	pr := e.getPeerRuntime(peerKey)
	if pr == nil {
		return nil
	}
	if e.handleExitDNSFrame(pr, peerKey, plainIP) {
		return nil
	}
	parsedPkt, okSrc := e.validateInboundPeerSource(pr, plainIP)
	if !okSrc {
		return nil // Reject spoofed sources and unsolicited exit traffic.
	}

	pr.rxBytes.Add(uint64(len(plainIP)))
	if srcMode == sourceDirect && srcEp.Addr != "" {
		e.onAuthenticatedInboundDirectRx(pr, peerKey, srcEp)
	} else if srcMode == sourcePeerRelay {
		pr.mu.Lock()
		pr.lastPeerRelayRx = time.Now()
		pr.mu.Unlock()
	}
	if !e.pktFilter.AllowInboundParsed(parsedPkt) {
		return nil
	}

	e.mu.RLock()
	isSelf := parsedPkt.DstIP == e.netMap.Self.IPv4 || parsedPkt.DstIP == e.netMap.Self.IPv6
	e.mu.RUnlock()
	if isSelf {
		if parsedPkt.Proto == pktutil.ProtoTCP && parsedPkt.TCPFlags&pktutil.TCPFlagSYN != 0 {
			pktutil.ClampTCPMSS(plainIP, e.tunDev.MTU())
		}
		return plainIP
	}
	if e.isSelfApprovedDestination(parsedPkt.DstIP) {
		if e.kernelGateway != nil && e.kernelGateway.Active() {
			if e.isAssignedPeerIP(pr, parsedPkt.SrcIP) && !e.gateway.IsForbiddenDestination(parsedPkt.DstIP) {
				e.kernelGateway.HandlePacket(plainIP)
			}
		} else if e.forwardingMode != kernelforward.ModeKernel {
			e.gateway.HandlePacket(plainIP)
		}
	}
	return nil
}
