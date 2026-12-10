package engine

import (
	"errors"
	"net/netip"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/crypto"
	"github.com/ackwrap/acktier/internal/daemon/kernelforward"
	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/pkg/types"
)

// inboundBatchCache amortizes per-packet RLock lookups, selector refreshes, and
// rxBytes atomic updates across a single OnTransportPacketBatch burst.
type inboundBatchCache struct {
	kernelLease  *time.Time
	kernelPolicy *kernelIngressPolicy
	kernelBatch  *tunWriteBatch
	hasSelf      bool
	selfV4       netip.Addr
	selfV6       netip.Addr
	lastPeerKey  types.PublicKey
	lastPeer     *peerRuntime
	lastRxBytes  uint64
	directBytes  uint64
	directEP     types.Endpoint
	selector     *transport.Selector
	refreshed    bool
	peerV4       netip.Addr
	peerV6       netip.Addr
}

func (c *inboundBatchCache) flush() {
	if c.lastPeer != nil && c.directBytes != 0 {
		c.selector.RecordPathTraffic(c.lastPeerKey, c.directEP, 0, c.directBytes)
		c.directBytes = 0
	}
	if c.lastPeer != nil && c.lastRxBytes > 0 {
		c.lastPeer.rxBytes.Add(c.lastRxBytes)
		c.lastRxBytes = 0
	}
}

func (c *inboundBatchCache) ensureSelf(e *Engine) {
	if c.hasSelf {
		return
	}
	e.mu.RLock()
	c.selfV4 = e.netMap.Self.IPv4
	c.selfV6 = e.netMap.Self.IPv6
	e.mu.RUnlock()
	c.hasSelf = true
}

func (c *inboundBatchCache) peer(e *Engine, peerKey types.PublicKey) *peerRuntime {
	if c.lastPeer != nil && c.lastPeerKey == peerKey {
		return c.lastPeer
	}
	c.flush()
	pr := e.getPeerRuntime(peerKey)
	c.lastPeerKey = peerKey
	c.selector = e.selector
	c.lastPeer = pr
	c.refreshed = false
	if pr != nil {
		pr.mu.RLock()
		c.peerV4 = pr.meta.IPv4
		c.peerV6 = pr.meta.IPv6
		pr.mu.RUnlock()
	} else {
		c.peerV4 = netip.Addr{}
		c.peerV6 = netip.Addr{}
	}
	return pr
}

// acceptInboundData decrypts one independently authenticated frame.
// Devices that opted into borrowed packets decrypt in place; other custom TUN
// implementations receive an independent owned plaintext slice so reused
// transport receive slabs can never overwrite data after ACL validation.
func (e *Engine) acceptInboundData(pkt []byte, srcEp types.Endpoint, srcMode incomingSource, relaySrc types.PublicKey) []byte {
	return e.acceptInboundDataCached(pkt, srcEp, srcMode, relaySrc, nil)
}

func (e *Engine) acceptInboundDataWithReturn(pkt []byte, srcEp types.Endpoint, srcMode incomingSource, relaySrc types.PublicKey, meshRet returnRoute) []byte {
	plain, _ := e.acceptInboundDataPeerWithReturn(pkt, srcEp, srcMode, relaySrc, meshRet)
	return plain
}

func (e *Engine) acceptInboundDataPeerWithReturn(pkt []byte, srcEp types.Endpoint, srcMode incomingSource, relaySrc types.PublicKey, meshRet returnRoute) ([]byte, types.PublicKey) {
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
	return e.acceptDecryptedInboundDataWithReturn(peerKey, plainIP, err, srcEp, srcMode, relaySrc, meshRet, nil), peerKey
}

func (e *Engine) acceptInboundDataWithReturnCached(pkt []byte, srcEp types.Endpoint, srcMode incomingSource, relaySrc types.PublicKey, meshRet returnRoute, cache *inboundBatchCache) []byte {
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
	return e.acceptDecryptedInboundDataWithReturn(peerKey, plainIP, err, srcEp, srcMode, relaySrc, meshRet, cache)
}

func (e *Engine) acceptInboundDataCached(pkt []byte, srcEp types.Endpoint, srcMode incomingSource, relaySrc types.PublicKey, cache *inboundBatchCache) []byte {
	return e.acceptInboundDataWithReturnCached(pkt, srcEp, srcMode, relaySrc, returnRoute{}, cache)
}

// acceptInboundDataInto decrypts one independently authenticated frame directly into dst.
func (e *Engine) acceptInboundDataInto(dst, pkt []byte, srcEp types.Endpoint, srcMode incomingSource, relaySrc types.PublicKey) []byte {
	return e.acceptInboundDataIntoWithReturn(dst, pkt, srcEp, srcMode, relaySrc, returnRoute{}, nil)
}

func (e *Engine) acceptInboundDataIntoWithReturn(dst, pkt []byte, srcEp types.Endpoint, srcMode incomingSource, relaySrc types.PublicKey, meshRet returnRoute, cache *inboundBatchCache) []byte {
	peerKey, plainIP, err := e.cryptoMgr.OpenPacketInto(dst, pkt)
	return e.acceptDecryptedInboundDataWithReturn(peerKey, plainIP, err, srcEp, srcMode, relaySrc, meshRet, cache)
}

func (e *Engine) acceptInboundDataIntoCached(dst, pkt []byte, srcEp types.Endpoint, srcMode incomingSource, relaySrc types.PublicKey, cache *inboundBatchCache) []byte {
	peerKey, plainIP, err := e.cryptoMgr.OpenPacketInto(dst, pkt)
	return e.acceptDecryptedInboundDataCached(peerKey, plainIP, err, srcEp, srcMode, relaySrc, cache)
}

func (e *Engine) acceptDecryptedInboundData(peerKey types.PublicKey, plainIP []byte, err error, srcEp types.Endpoint, srcMode incomingSource, relaySrc types.PublicKey) []byte {
	return e.acceptDecryptedInboundDataCached(peerKey, plainIP, err, srcEp, srcMode, relaySrc, nil)
}

func (e *Engine) acceptDecryptedInboundDataCached(peerKey types.PublicKey, plainIP []byte, err error, srcEp types.Endpoint, srcMode incomingSource, relaySrc types.PublicKey, cache *inboundBatchCache) []byte {
	return e.acceptDecryptedInboundDataWithReturn(peerKey, plainIP, err, srcEp, srcMode, relaySrc, returnRoute{}, cache)
}

func (e *Engine) acceptDecryptedInboundDataWithReturn(peerKey types.PublicKey, plainIP []byte, err error, srcEp types.Endpoint, srcMode incomingSource, relaySrc types.PublicKey, meshRet returnRoute, cache *inboundBatchCache) []byte {
	if !e.allowInboundPeerPath(peerKey, srcEp, srcMode, meshRet) {
		return nil
	}
	if errors.Is(err, crypto.ErrNoActiveSession) {
		e.recoverMissingPeerSession(peerKey, srcEp, srcMode, relaySrc, meshRet)
		return nil
	}
	if err != nil || (srcMode != sourceDirect && relaySrc != peerKey) {
		return nil
	}
	var pr *peerRuntime
	if cache != nil {
		pr = cache.peer(e, peerKey)
	} else {
		pr = e.getPeerRuntime(peerKey)
	}
	if pr == nil {
		return nil
	}
	var reply returnRoute
	if srcMode == sourceDirect {
		reply = directReturnRoute(srcEp)
		if cache != nil {
			cache.directEP = srcEp
			cache.directBytes += uint64(len(plainIP))
		} else {
			e.selector.RecordPathTraffic(peerKey, srcEp, 0, uint64(len(plainIP)))
		}
	} else if srcMode == sourcePeerRelay {
		reply = meshRet
	}
	if e.handleInboundCtrlProxyFrame(pr, peerKey, plainIP, srcEp, srcMode, reply) {
		return nil
	}
	if e.handleExitDNSFrame(pr, peerKey, plainIP, reply) {
		return nil
	}
	if e.handleChoiceFrame(pr, plainIP, reply) {
		return nil
	}
	if e.handleInboundExitStreamFrame(pr, peerKey, plainIP, reply) {
		return nil
	}

	var (
		parsedPkt pktutil.ParsedPacket
		okSrc     bool
	)
	if cache != nil {
		if pkt, parseErr := pktutil.Parse(plainIP); parseErr == nil && pkt.SrcIP.IsValid() && pkt.DstIP.IsValid() {
			srcIP := pkt.SrcIP.Unmap()
			if (srcIP == cache.peerV4 || srcIP == cache.peerV6) && e.isOverlayAddr(srcIP) && !e.isMagicDNS(srcIP) && !types.IsSpecialNonRoutableAddr(srcIP) {
				parsedPkt, okSrc = pkt, true
			} else {
				parsedPkt, okSrc = e.validateInboundPeerSource(pr, plainIP)
			}
		}
	} else {
		parsedPkt, okSrc = e.validateInboundPeerSource(pr, plainIP)
	}
	if !okSrc {
		return nil // Reject spoofed sources and unsolicited exit traffic.
	}

	if cache != nil {
		cache.lastRxBytes += uint64(len(plainIP))
	} else {
		pr.rxBytes.Add(uint64(len(plainIP)))
	}
	if srcMode == sourceDirect && srcEp.Addr != "" {
		if cache == nil || !cache.refreshed {
			e.onAuthenticatedInboundDirectRx(pr, peerKey, srcEp)
			if cache != nil {
				cache.refreshed = true
			}
		}
	}
	if !e.pktFilter.AllowInboundParsed(parsedPkt) {
		return nil
	}
	e.wakeSleepingPeer(pr)
	e.clampReturnMSS(pr, reply, parsedPkt, plainIP)

	var isSelf bool
	if cache != nil {
		cache.ensureSelf(e)
		isSelf = parsedPkt.DstIP == cache.selfV4 || parsedPkt.DstIP == cache.selfV6
	} else {
		e.mu.RLock()
		isSelf = parsedPkt.DstIP == e.netMap.Self.IPv4 || parsedPkt.DstIP == e.netMap.Self.IPv6
		e.mu.RUnlock()
	}
	if isSelf {
		e.returnPaths.observe(pr, parsedPkt, reply)
		return plainIP
	}
	if cache != nil && cache.kernelPolicy != nil {
		dst := parsedPkt.DstIP
		if cache.kernelPolicy.peers[parsedPkt.SrcIP] == pr && !e.isOverlayAddr(dst) &&
			!types.IsSpecialNonRoutableAddr(dst) && containsApprovedRoute(cache.kernelPolicy.routes, dst) &&
			!e.gateway.IsForbiddenDestination(dst) {
			e.returnPaths.observe(pr, parsedPkt, reply)
			cache.queueKernelPacket(e, plainIP)
		}
		return nil
	}
	if e.isSelfApprovedDestination(parsedPkt.DstIP) {
		if e.kernelGateway != nil && e.kernelGateway.Active() && !e.exitUpstreamEnabled() {
			if e.isAssignedPeerIP(pr, parsedPkt.SrcIP) && !e.gateway.IsForbiddenDestination(parsedPkt.DstIP) {
				e.returnPaths.observe(pr, parsedPkt, reply)
				e.kernelGateway.HandlePacket(plainIP)
			}
		} else if e.forwardingMode != kernelforward.ModeKernel {
			e.returnPaths.observe(pr, parsedPkt, reply)
			e.gateway.HandlePacket(plainIP)
		}
	}
	return nil
}
