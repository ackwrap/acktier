package engine

import (
	"errors"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/crypto"
	"github.com/ackwrap/acktier/internal/daemon/kernelforward"
	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/pkg/types"
)

// acceptInboundData decrypts one independently authenticated frame.
// Devices that opted into borrowed packets decrypt in place; other custom TUN
// implementations receive an independent owned plaintext slice so reused
// transport receive slabs can never overwrite data after ACL validation.
func (e *Engine) acceptInboundData(pkt []byte, srcEp types.Endpoint, srcMode incomingSource, relaySrc types.PublicKey) []byte {
	var (
		peerKey types.PublicKey
		plainIP []byte
		err     error
	)
	if e.acceptsBorrowed {
		peerKey, plainIP, err = e.cryptoMgr.OpenPacketInPlace(pkt)
	} else {
		peerKey, plainIP, err = e.cryptoMgr.OpenPacket(pkt)
	}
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
			pktutil.ClampTCPMSS(plainIP, e.effectivePeerMTU(pr))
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
