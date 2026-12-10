package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/ctrlproxy"
	"github.com/ackwrap/acktier/internal/daemon/dns"
	"github.com/ackwrap/acktier/internal/daemon/exitstream"
	"github.com/ackwrap/acktier/internal/daemon/exitupstream"
	"github.com/ackwrap/acktier/internal/daemon/netstack"
	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/pkg/types"
)

type exitDNSWait struct {
	peer types.PublicKey
	done chan []byte
	body []byte
	seen uint64
	n    int
}

func (e *Engine) newDNSGateway() *netstack.Gateway {
	return netstack.NewGateway(netstack.GatewayOptions{
		MTU:          e.tunDev.MTU(),
		LocalService: e.isMagicDNS,
		AllowFlow: func(src netip.Addr, _ uint16, _ netip.Addr, port uint16, proto uint8) bool {
			return proto == pktutil.ProtoTCP && port == 53 && e.isSelfAddress(src)
		},
		DialTCP: func(context.Context, string, string) (net.Conn, error) {
			client, server := net.Pipe()
			go dns.ServeTCP(context.Background(), server, e.resolveMagicDNS)
			return client, nil
		},
		SendBack: func(raw []byte) {
			if e.isRunning() {
				_ = e.tunDev.WritePacket(raw)
			}
		},
	})
}

func (e *Engine) isSelfAddress(addr netip.Addr) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.isRunning() && addr.IsValid() &&
		(addr == e.netMap.Self.IPv4 || addr == e.netMap.Self.IPv6)
}

func (e *Engine) handleMagicDNS(raw []byte) bool {
	dst, ok := tun.ExtractDstIP(raw)
	if !ok || !e.isMagicDNS(dst) {
		return false
	}
	pkt, err := pktutil.Parse(raw)
	if err != nil || !e.isSelfAddress(pkt.SrcIP) {
		return true
	}
	if pkt.IsEchoRequest() {
		reply, _ := pktutil.BuildICMPEchoReply(pkt)
		_ = e.tunDev.WritePacket(reply)
		return true
	}
	if pkt.DstPort != 53 {
		return true
	}
	if pkt.Proto == pktutil.ProtoTCP {
		e.dnsGateway.HandlePacket(raw)
		return true
	}
	if pkt.Proto != pktutil.ProtoUDP || !e.acquireDNSWorker() {
		return true
	}
	pkt.Payload = append([]byte(nil), pkt.Payload...)
	go func() {
		defer e.releaseDNSWorker()
		ctx, cancel := context.WithTimeout(context.Background(), dns.QueryTimeout)
		defer cancel()
		wire, err := e.resolveMagicDNS(ctx, pkt.Payload)
		if err != nil || !e.isSelfAddress(pkt.SrcIP) || !e.isMagicDNS(pkt.DstIP) {
			return
		}
		limit := e.tunDev.MTU() - 28
		if pkt.Version == 6 {
			limit = e.tunDev.MTU() - 48
		}
		wire = dns.FitUDP(pkt.Payload, wire, limit)
		if len(wire) != 0 {
			_ = e.tunDev.WritePacket(pktutil.BuildUDPPacket(pkt.DstIP, pkt.SrcIP, 53, pkt.SrcPort, wire))
		}
	}()
	return true
}

func (e *Engine) resolveMagicDNS(ctx context.Context, query []byte) ([]byte, error) {
	var forward dns.ForwardQuery
	if e.stateMgr.Get().ExitNode != "" {
		forward = e.forwardMagicDNS
	}
	return e.dnsResolver.Resolve(ctx, query, forward)
}

func (e *Engine) queryExitDNS(ctx context.Context, query []byte) ([]byte, error) {
	if len(query) > dns.DNSChunkSize {
		return nil, errors.New("query exceeds the exit DNS datagram limit")
	}
	e.mu.RLock()
	pr := e.exitNodePeer
	e.mu.RUnlock()
	if pr == nil || !e.allowExitDNS(pr, dns.DNSRequest, false) {
		return nil, errors.New("exit DNS is unavailable or not permitted")
	}
	pr.mu.RLock()
	peer := pr.meta.NodeKey
	pr.mu.RUnlock()

	id := cryptoRandUint64()
	w := &exitDNSWait{peer: peer, done: make(chan []byte, 1)}
	e.dnsMu.Lock()
	if len(e.dnsQueries) >= cap(e.dnsSlots) || e.dnsQueries[id] != nil {
		e.dnsMu.Unlock()
		return nil, errors.New("too many pending DNS requests")
	}
	e.dnsQueries[id] = w
	e.dnsMu.Unlock()
	defer func() {
		e.dnsMu.Lock()
		if e.dnsQueries[id] == w {
			delete(e.dnsQueries, id)
		}
		e.dnsMu.Unlock()
	}()

	request := dns.ExitFrame{Kind: dns.DNSRequest, ID: id, Total: len(query), Data: query}.Marshal()
	e.encryptAndDispatchToPeer(pr, request, returnRoute{})
	retry := time.NewTicker(1200 * time.Millisecond)
	defer retry.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-retry.C:
			if !e.allowExitDNS(pr, dns.DNSRequest, false) {
				return nil, errors.New("exit DNS selection changed")
			}
			e.encryptAndDispatchToPeer(pr, request, returnRoute{})
		case answer := <-w.done:
			if !dns.ValidResponse(query, answer) || !e.allowExitDNS(pr, dns.DNSResponse, true) {
				return nil, errors.New("exit DNS returned no matching response")
			}
			return answer, nil
		}
	}
}

func (e *Engine) handleExitDNSFrame(pr *peerRuntime, peer types.PublicKey, raw []byte, returnVia returnRoute) bool {
	if !dns.IsExitFrame(raw) {
		return false
	}
	frame, ok := dns.ParseExitFrame(raw)
	if !ok || !e.allowExitDNS(pr, frame.Kind, true) {
		return true
	}
	if frame.Kind == dns.DNSResponse {
		e.acceptExitDNSChunk(peer, frame)
		return true
	}
	if !dns.ValidQuery(frame.Data) || !e.acquireDNSWorker() {
		return true
	}
	frame.Data = append([]byte(nil), frame.Data...)
	go func() {
		defer e.releaseDNSWorker()
		ctx, cancel := context.WithTimeout(context.Background(), dns.QueryTimeout)
		defer cancel()
		reply, err := e.resolvePeerExitDNS(ctx, peer, frame.Data)
		if err != nil || len(reply) > 65535 || !dns.ValidResponse(frame.Data, reply) ||
			!e.allowExitDNS(pr, dns.DNSResponse, false) {
			return
		}
		for offset := 0; offset < len(reply); offset += dns.DNSChunkSize {
			response := dns.ExitFrame{
				Kind: dns.DNSResponse, ID: frame.ID, Offset: offset, Total: len(reply),
				Data: reply[offset:min(len(reply), offset+dns.DNSChunkSize)],
			}
			e.encryptAndDispatchToPeer(pr, response.Marshal(), returnVia)
		}
	}()
	return true
}

func (e *Engine) resolveOnExit(ctx context.Context, query []byte) ([]byte, error) {
	if e.exitUpstream != nil && e.exitUpstream.Enabled() {
		return e.exitUpstream.ExchangeDNS(ctx, query)
	}
	return e.resolveDirectOnExit(ctx, query)
}

func (e *Engine) resolvePeerExitDNS(ctx context.Context, peer types.PublicKey, query []byte) ([]byte, error) {
	id, spec, err := e.selectedChoice(peer)
	if err != nil {
		return nil, err
	}
	if id == "" {
		return e.resolveOnExit(ctx, query)
	}
	if id == directChoice {
		return e.resolveDirectOnExit(ctx, query)
	}
	return exitupstream.ExchangeDNS(ctx, e.gatewayBaseDial, spec, query, nil)
}

func (e *Engine) resolveDirectOnExit(ctx context.Context, query []byte) ([]byte, error) {
	if e.exitDNSQuery != nil {
		return e.exitDNSQuery(ctx, query)
	}
	var servers []netip.Addr
	var dial func(context.Context, string, string) (net.Conn, error)
	if e.underlay != nil {
		if snap := e.underlay.Snapshot(); snap != nil {
			servers = snap.DNS
			if !e.underlay.Active() {
				servers = append(slices.Clone(snap.HostDNS), servers...)
			}
		}
		dial = e.underlay.DialContext
	} else {
		servers = underlay.PhysicalDNSServers(ctx, e.tunDev.Name())
	}
	upstreams := make([]string, 0, len(servers))
	for _, s := range servers {
		if name := s.String(); !e.isMagicDNS(s) && !slices.Contains(upstreams, name) {
			upstreams = append(upstreams, name)
		}
	}
	return dns.Exchange(ctx, query, upstreams, dial)
}

func (e *Engine) allowExitDNS(pr *peerRuntime, kind byte, inbound bool) bool {
	e.mu.RLock()
	self, selected := e.netMap.Self, e.exitNodePeer
	running := e.isRunning()
	pr.mu.RLock()
	peer := pr.meta
	pr.mu.RUnlock()
	validPeer := e.peersByKey[peer.NodeKey] == pr
	e.mu.RUnlock()
	if !running || !validPeer {
		return false
	}
	client, exit := self, peer
	if (kind == dns.DNSRequest) == inbound {
		client, exit = peer, self
	} else if pr != selected {
		return false
	}
	hasDefault := false
	for _, p := range exit.ApprovedRoutes {
		if p.Bits() == 0 {
			hasDefault = true
			break
		}
	}
	if !hasDefault {
		return false
	}
	if !inbound && kind == dns.DNSRequest {
		confirmed, missed := pr.exitProbeState()
		if missed {
			return false
		}
		if !confirmed && !peer.Online {
			mode, _, _, _ := e.peekPathDecision(pr, peer.NodeKey)
			active := mode == pathDecisionDirect || mode == pathDecisionPeerMesh ||
				(mode == pathDecisionCenterRelay && e.cryptoMgr.HasActiveSession(peer.NodeKey))
			if exitPathUnavailable(confirmed, missed, peer.Online, active) {
				return false
			}
		}
	}
	return (client.IPv4.IsValid() && exit.IPv4.IsValid() && e.pktFilter.AllowsTuple(client.IPv4, 0, exit.IPv4, 53, pktutil.ProtoUDP)) ||
		(client.IPv6.IsValid() && exit.IPv6.IsValid() && e.pktFilter.AllowsTuple(client.IPv6, 0, exit.IPv6, 53, pktutil.ProtoUDP))
}

func (e *Engine) allowQueuedPacket(pr *peerRuntime, raw []byte) bool {
	if isChoiceFrame(raw) {
		return e.choiceAllowed(pr, raw[1] == 'r')
	}
	if ctrlproxy.IsFrame(raw) {
		return true
	}
	if exitstream.IsFrame(raw) {
		return e.allowQueuedExitStreamFrame(pr, raw)
	}
	if dns.IsExitFrame(raw) {
		message, ok := dns.ParseExitFrame(raw)
		return ok && e.allowExitDNS(pr, message.Kind, false)
	}
	return e.pktFilter.AllowOutbound(raw)
}

func (e *Engine) acceptExitDNSChunk(peer types.PublicKey, f dns.ExitFrame) {
	e.dnsMu.Lock()
	defer e.dnsMu.Unlock()
	w := e.dnsQueries[f.ID]
	if w == nil || w.peer != peer {
		return
	}
	if w.body == nil {
		w.body = make([]byte, f.Total)
	}
	bit := uint64(1) << (f.Offset / dns.DNSChunkSize)
	if len(w.body) != f.Total || w.seen&bit != 0 {
		return
	}
	w.seen |= bit
	w.n += copy(w.body[f.Offset:], f.Data)
	if w.n == len(w.body) {
		delete(e.dnsQueries, f.ID)
		w.done <- w.body
	}
}

func (e *Engine) cancelDNSQueries() {
	e.dnsMu.Lock()
	defer e.dnsMu.Unlock()
	for id, w := range e.dnsQueries {
		delete(e.dnsQueries, id)
		close(w.done)
	}
}

func (e *Engine) acquireDNSWorker() bool {
	select {
	case e.dnsSlots <- struct{}{}:
		return true
	default:
		return false
	}
}

func (e *Engine) releaseDNSWorker() { <-e.dnsSlots }
