package engine

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/nat"
	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

type stunProbeEntry struct {
	serverAddr netip.AddrPort
	target     nat.STUNTarget
	sentAt     time.Time
}

func cryptoRandUint64() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	v := binary.LittleEndian.Uint64(b[:])
	if v == 0 {
		return 1
	}
	return v
}

// NotifyNetworkChange clears stale connection hints, starts STUN and roaming
// probes, and requests a heartbeat when the host changes networks.
func (e *Engine) NotifyNetworkChange() {
	e.invalidateLocalInterfaceIPs()
	if e.underlay != nil {
		e.refreshSystemNetwork(nil, true, false)
		return
	}
	e.restartEndpointDiscovery()
}

func (e *Engine) restartEndpointDiscovery() {
	if !e.isRunning() {
		return
	}
	e.gateway.RevalidateFlows()
	e.revalidateExitStreams()
	e.mu.RLock()
	peers := make([]*peerRuntime, 0, len(e.peersByKey))
	for _, pr := range e.peersByKey {
		peers = append(peers, pr)
	}
	e.mu.RUnlock()

	e.natDetector.ResetObservations()
	e.stunMu.Lock()
	clear(e.pendingSTUN)
	clear(e.pendingStandardSTUN)
	e.stunMu.Unlock()
	e.portMapper.Reset()
	e.selector.RefreshPeerNetworks(e.tunDev.Name(), e.underlay)
	e.selector.OnLocalNetworkChange()
	e.sendSTUNProbes(context.Background(), false)
	go e.refreshNATBehavior(context.Background(), false)
	e.relayCli.SendServerPing()

	go func() {
		time.Sleep(50 * time.Millisecond)
		e.requestImmediateHeartbeat()

		for _, pr := range peers {
			pr.mu.Lock()
			online := pr.meta.Online
			peerKey := pr.meta.NodeKey
			endpoints := pr.meta.Endpoints
			pr.lastPunch = time.Time{} // bypass punch cooldown on local network switch
			pr.udpPunch = nil
			pr.mu.Unlock()
			pr.resetAutoPathState()
			e.resetPeerPathMTU(pr)
			e.selector.SetCandidates(peerKey, endpoints)
			if !online {
				continue
			}
			e.triggerCoordinatedHolePunch(pr)
			e.probePeerCandidates(peerKey, e.selector.AllCandidates(peerKey), false)
		}
	}()
}

func (e *Engine) triggerCoordinatedHolePunch(pr *peerRuntime) {
	if !e.pinnedPeerRelay(pr.nodeKey).IsZero() {
		return
	}
	pr.mu.Lock()
	if time.Since(pr.lastPunch) < 2*time.Second {
		pr.mu.Unlock()
		return
	}
	pr.lastPunch = time.Now()
	peerKey := pr.meta.NodeKey
	pr.mu.Unlock()

	go func() {
		kind, step, _, _ := e.natDetector.Snapshot()
		myEps := e.collectLocalEndpoints()
		coordPkt, err := protocol.EncodeAuthPunchCoord(e.cryptoMgr.LocalPublicKey(), peerKey, false, byte(kind), step, time.Now().UnixNano(), myEps, func(data []byte) ([protocol.ControlAuthTagSize]byte, error) {
			return e.cryptoMgr.SignControl(peerKey, data)
		})
		coordinated := false
		if err == nil {
			coordinated = e.relayCli.Send(peerKey, coordPkt) == nil ||
				e.sendViaPeerMesh(peerKey, coordPkt) == nil
		}

		cands := e.selector.AllCandidates(peerKey)
		e.executePunchBurst(peerKey, cands, nat.KindUnknown, 0, coordinated)
	}()
}

func (e *Engine) executePunchBurst(peerKey types.PublicKey, cands []types.Endpoint, peerKind nat.Kind, peerStep int16, coordinated bool) {
	if !e.isRunning() || !e.pinnedPeerRelay(peerKey).IsZero() {
		return
	}
	pr := e.getPeerRuntime(peerKey)
	if pr == nil {
		return
	}
	cands = e.safePeerCandidates(cands)
	if !e.disableUDP && e.hub.HasProto(types.ProtoUDP) {
		udpTargets := nat.BuildUDPPunchTargets(cands, peerKind, peerStep)
		if len(udpTargets) > 12 {
			udpTargets = udpTargets[:12]
		}
		var punch *udpPunchAttempt
		if coordinated && len(udpTargets) > 0 {
			e.natDetector.NotePunchDemand(e.now())
			punch = e.beginUDPPunch(pr, peerKind, cands)
		}
		for round := 0; round < 3; round++ {
			for _, addr := range udpTargets {
				ep := types.Endpoint{Proto: types.ProtoUDP, Addr: addr}
				e.sendNewPeerProbe(context.Background(), pr, ep, false, punch)
			}
			if round < 2 && len(udpTargets) > 0 {
				time.Sleep(40 * time.Millisecond)
			}
		}
	}

	e.probePeerCandidates(peerKey, cands, false)
}

func (e *Engine) buildAuthProbe(pktType protocol.PacketType, peerKey types.PublicKey, probeID uint64, txNano int64, obs string) ([]byte, error) {
	return protocol.EncodeAuthProbePacket(pktType, e.cryptoMgr.LocalPublicKey(), peerKey, probeID, txNano, obs, func(data []byte) ([protocol.ControlAuthTagSize]byte, error) {
		return e.cryptoMgr.SignControl(peerKey, data)
	})
}

// onAuthenticatedInboundDirectRx refreshes LastRx if srcEp is ALREADY round-trip verified;
// otherwise it dispatches an immediate bound Ping probe so dynamic NAT pinholes verify in 1 RTT without trusting spoofed source IPs!
func (e *Engine) onAuthenticatedInboundDirectRx(pr *peerRuntime, peerKey types.PublicKey, srcEp types.Endpoint) {
	if pr == nil || !e.pinnedPeerRelay(peerKey).IsZero() {
		return
	}
	if e.selector.RefreshVerifiedRx(peerKey, srcEp) {
		return
	}
	srcEp, ok := e.selector.SanitizeEndpoint(srcEp)
	if !ok {
		return
	}
	if e.selector.RefreshVerifiedRx(peerKey, srcEp) {
		return
	}
	pr.mu.Lock()
	canChallenge := time.Since(pr.lastDirectChallenge) >= 250*time.Millisecond
	if canChallenge {
		pr.lastDirectChallenge = time.Now()
	}
	pr.mu.Unlock()
	if canChallenge {
		// Attach an active matching NAT punch attempt so dynamic pinhole
		// verification is still recognized as a verified UDP hole punch.
		punch := pr.activeUDPPunchFor(srcEp, time.Now())
		// Send first bound challenge probe synchronously for instant 1-RTT verification, then calibrate!
		e.sendNewPeerProbe(context.Background(), pr, srcEp, false, punch)
		go e.probePeerCalibrationBurst(peerKey, []types.Endpoint{srcEp})
	}
}

func (e *Engine) allowInboundPeerPing(pr *peerRuntime) bool {
	now := time.Now()
	pr.mu.Lock()
	defer pr.mu.Unlock()
	if now.Sub(pr.lastInboundPingWin) >= peerProbePeriod {
		pr.lastInboundPingWin = now
		pr.inboundPingCount = 1
		return true
	}
	if pr.inboundPingCount >= peerInboundProbeLimit {
		return false
	}
	pr.inboundPingCount++
	return true
}

func (e *Engine) probePeerCalibrationBurst(peerKey types.PublicKey, cands []types.Endpoint) {
	const rounds = 3
	for i := range rounds {
		if !e.isRunning() {
			return
		}
		e.probePeerCandidates(peerKey, cands, true)
		if i+1 < rounds {
			time.Sleep(peerProbePeriod)
		}
	}
	time.Sleep(270 * time.Millisecond)
	if e.isRunning() {
		e.recomputeMeshRoutes()
		e.requestImmediateHeartbeat()
	}
}

func (e *Engine) probePeerCandidates(peerKey types.PublicKey, cands []types.Endpoint, measure bool) {
	if !e.isRunning() || !e.pinnedPeerRelay(peerKey).IsZero() {
		return
	}
	pr := e.getPeerRuntime(peerKey)
	if pr == nil {
		return
	}
	for _, ep := range e.safePeerCandidates(cands) {
		go func(targetEp types.Endpoint) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			e.sendNewPeerProbe(ctx, pr, targetEp, measure, nil)
		}(ep)
	}
}

func (e *Engine) sendControlOrProbeToPeer(pr *peerRuntime, pkt []byte) {
	pr.mu.RLock()
	peerKey := pr.meta.NodeKey
	pr.mu.RUnlock()

	directOnly := e.peerDirectOnly(peerKey)
	if !e.pinnedPeerRelay(peerKey).IsZero() && !directOnly {
		_ = e.sendViaPeerMesh(peerKey, pkt)
		return
	}
	cands := e.selector.AllCandidates(peerKey)
	for _, ep := range cands {
		if ep.Proto.UsesUDP() && e.disableUDP {
			continue
		}
		if !e.hub.HasProto(ep.Proto) || !e.selector.AllowCandidateFanout(peerKey, ep) {
			continue
		}
		go func(targetEp types.Endpoint) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = e.sendPeerPacket(ctx, targetEp, pkt)
		}(ep)
	}
	if directOnly {
		return
	}
	_ = e.sendViaPeerMesh(peerKey, pkt)
	_ = e.relayCli.Send(peerKey, pkt)
}

func (e *Engine) safePeerCandidates(in []types.Endpoint) []types.Endpoint {
	out := make([]types.Endpoint, 0, min(len(in), transport.MaxCandidatesPerPeer))
	seen := make(map[types.Endpoint]bool)
	for _, raw := range in {
		if ep, ok := e.selector.SanitizeEndpoint(raw); ok && !seen[ep] {
			seen[ep] = true
			out = append(out, ep)
			if len(out) >= transport.MaxCandidatesPerPeer {
				break
			}
		}
	}
	return out
}

// All peer-directed packets pass the same address policy, including sends
// triggered directly by NAT coordination and replies to observed endpoints.
// Control-server STUN addresses are handled separately.
func (e *Engine) sendPeerPacket(ctx context.Context, raw types.Endpoint, pkt []byte) error {
	if !e.isRunning() {
		return errors.New("data plane is not authorized")
	}
	ep, ok := e.selector.SanitizeEndpoint(raw)
	if !ok || (e.disableUDP && ep.Proto.UsesUDP()) {
		return errors.New("invalid or disabled peer endpoint")
	}
	return e.hub.Send(ctx, ep, pkt)
}

func (e *Engine) sendSanitizedPeerBatch(ctx context.Context, ep types.Endpoint, pkts [][]byte) (int, error) {
	if !e.isRunning() {
		return 0, errors.New("data plane is not authorized")
	}
	if _, ok := e.selector.SanitizeEndpoint(ep); !ok || (e.disableUDP && ep.Proto.UsesUDP()) {
		return 0, errors.New("invalid or disabled peer endpoint")
	}
	return e.hub.SendBatch(ctx, ep, pkts)
}

func (e *Engine) sendBoundPeerBatch(ctx context.Context, ep types.Endpoint, connID uint64, peer types.PublicKey, pkts [][]byte) (int, error) {
	if !e.isRunning() {
		return 0, errors.New("data plane is not authorized")
	}
	if _, ok := e.selector.SanitizeEndpoint(ep); !ok || (e.disableUDP && ep.Proto.UsesUDP()) {
		return 0, errors.New("invalid or disabled peer endpoint")
	}
	if ep.Proto == types.ProtoTCP {
		return e.hub.SendTCPConnectionBatch(ctx, ep, connID, pkts)
	}
	return e.hub.SendBoundBatch(ctx, ep, connID, peer, pkts)
}

func (e *Engine) collectLocalEndpoints() []types.Endpoint {
	var extra []types.Endpoint
	if !e.disableUDP {
		for _, mapped := range e.natDetector.MappedEndpoints() {
			if mapped.IsValid() {
				extra = append(extra, types.Endpoint{Proto: types.ProtoUDP, Addr: mapped.String()})
			}
		}
	}
	extra = append(extra, e.portMapper.MappedEndpoints()...)

	all := e.hub.LocalEndpoints(e.tunDev.Name(), extra)
	if !e.disableUDP {
		return all
	}
	filtered := make([]types.Endpoint, 0, len(all))
	for _, ep := range all {
		if !ep.Proto.UsesUDP() {
			filtered = append(filtered, ep)
		}
	}
	return filtered
}

func (e *Engine) collectLocalTransportPorts() types.TransportPorts {
	ports := e.hub.LocalPortNums()
	if e.disableUDP && ports != nil {
		delete(ports, types.ProtoUDP)
		delete(ports, types.ProtoHY2)
		if len(ports) == 0 {
			return nil
		}
	}
	return ports
}

func isLoopbackControlURL(rawURL string) bool {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	host := strings.TrimSpace(u.Hostname())
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

func (e *Engine) syncPublicSTUNFallback(serverURL string) {
	allow := e.enablePublicSTUN && (len(e.publicSTUNServers) > 0 || !isLoopbackControlURL(serverURL))
	pub := e.cryptoMgr.LocalPublicKey()
	e.natDetector.SetPublicSTUNFallback(allow, pub[:], e.publicSTUNServers)
}

func (e *Engine) expirePendingSTUNLocked(now time.Time) []stunProbeEntry {
	var expired []stunProbeEntry
	for k, v := range e.pendingSTUN {
		if now.Sub(v.sentAt) > 5*time.Second {
			expired = append(expired, v)
			delete(e.pendingSTUN, k)
		}
	}
	for k, v := range e.pendingStandardSTUN {
		if now.Sub(v.sentAt) > 5*time.Second {
			expired = append(expired, v)
			delete(e.pendingStandardSTUN, k)
		}
	}
	return expired
}

func (e *Engine) recordPendingSTUN(token [16]byte, serverAddr netip.AddrPort, target nat.STUNTarget) {
	now := e.now()
	e.stunMu.Lock()
	expired := e.expirePendingSTUNLocked(now)
	if len(e.pendingSTUN) < 64 {
		e.pendingSTUN[token] = stunProbeEntry{serverAddr: serverAddr, target: target, sentAt: now}
	}
	e.stunMu.Unlock()
	for _, t := range expired {
		e.natDetector.RecordSTUNProbeTimeout(t.target, t.sentAt, now)
	}
}

func (e *Engine) consumePendingSTUN(token [16]byte, fromAddr netip.AddrPort) (time.Duration, nat.STUNTarget, bool) {
	now := e.now()
	e.stunMu.Lock()
	defer e.stunMu.Unlock()
	ent, ok := e.pendingSTUN[token]
	if !ok || ent.serverAddr != fromAddr {
		return 0, nat.STUNTarget{}, false
	}
	age := now.Sub(ent.sentAt)
	if age < 0 || age > 5*time.Second {
		return 0, nat.STUNTarget{}, false
	}
	delete(e.pendingSTUN, token)
	return age, ent.target, true
}

func (e *Engine) recordPendingStandardSTUN(txID protocol.STUNTransactionID, serverAddr netip.AddrPort, target nat.STUNTarget) {
	now := e.now()
	e.stunMu.Lock()
	expired := e.expirePendingSTUNLocked(now)
	if len(e.pendingStandardSTUN) < 64 {
		e.pendingStandardSTUN[txID] = stunProbeEntry{serverAddr: serverAddr, target: target, sentAt: now}
	}
	e.stunMu.Unlock()
	for _, t := range expired {
		e.natDetector.RecordSTUNProbeTimeout(t.target, t.sentAt, now)
	}
}

func (e *Engine) consumePendingStandardSTUN(txID protocol.STUNTransactionID, fromAddr netip.AddrPort) (time.Duration, nat.STUNTarget, bool) {
	now := e.now()
	e.stunMu.Lock()
	defer e.stunMu.Unlock()
	ent, ok := e.pendingStandardSTUN[txID]
	if !ok || ent.serverAddr != fromAddr {
		return 0, nat.STUNTarget{}, false
	}
	age := now.Sub(ent.sentAt)
	if age < 0 || age > 5*time.Second {
		return 0, nat.STUNTarget{}, false
	}
	delete(e.pendingStandardSTUN, txID)
	return age, ent.target, true
}

func (e *Engine) sendSTUNProbes(ctx context.Context, manual bool) {
	if ctx.Err() != nil || !e.isRunning() || e.disableUDP || !e.hub.HasProto(types.ProtoUDP) {
		return
	}
	now := e.now()
	e.stunMu.Lock()
	expired := e.expirePendingSTUNLocked(now)
	e.stunMu.Unlock()
	for _, t := range expired {
		e.natDetector.RecordSTUNProbeTimeout(t.target, t.sentAt, now)
	}

	targets := e.natDetector.BeginSTUNRound(now, manual)
	if targets[0].Address == "" && targets[1].Address == "" {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	sendStandard := !e.natDetector.HasFreshNativeObservation(now)
	var wg sync.WaitGroup
	for _, target := range targets {
		if target.Address != "" {
			wg.Go(func() { e.sendSTUNTarget(ctx, target, now, sendStandard) })
		}
	}
	wg.Wait()
}

func (e *Engine) sendSTUNTarget(ctx context.Context, target nat.STUNTarget, now time.Time, sendStandard bool) {
	v4, v6 := e.hub.ListenerFamilies(types.ProtoUDP)
	sent := trySTUNBinding(ctx, target.Address, v4, v6, e.underlay.LookupNetIP, func(addr netip.AddrPort) bool {
		return e.sendSTUNBinding(ctx, target, addr, sendStandard)
	})
	if !sent && !errors.Is(ctx.Err(), context.Canceled) {
		e.natDetector.RecordSTUNProbeTimeout(target, now, e.now())
	}
}

func (e *Engine) sendSTUNBinding(ctx context.Context, target nat.STUNTarget, addr netip.AddrPort, sendStandard bool) bool {
	ep := types.Endpoint{Proto: types.ProtoUDP, Addr: addr.String()}
	sent := false
	if target.Protocol != nat.STUNProtoRFC5389 {
		var req protocol.NATProbeRequest
		rand.Read(req.Token[:])
		e.recordPendingSTUN(req.Token, addr, target)
		if err := e.hub.Send(ctx, ep, protocol.EncodeNATProbeRequest(req)); err == nil {
			sent = true
		} else {
			e.consumePendingSTUN(req.Token, addr)
		}
		if !sendStandard {
			return sent
		}
	}
	// A center-configured target may also be a standard RFC 5389 server.
	var txID protocol.STUNTransactionID
	rand.Read(txID[:])
	target.Protocol = nat.STUNProtoRFC5389
	e.recordPendingStandardSTUN(txID, addr, target)
	if err := e.hub.Send(ctx, ep, protocol.EncodeSTUNBindingRequest(txID)); err != nil {
		e.consumePendingStandardSTUN(txID, addr)
		return sent
	}
	return true
}

func (e *Engine) refreshPortMappings(ctx context.Context) {
	e.mu.RLock()
	captured := e.systemExitActive
	e.mu.RUnlock()
	if captured {
		// Router discovery libraries create unmanaged multicast sockets.
		return
	}
	for _, ip := range localInterfaceIPs() {
		if !ip.Is4() || !ip.IsPrivate() || e.isOverlayAddr(ip) {
			continue
		}
		ports := e.hub.LocalPortsOn(ip)
		if e.disableUDP {
			delete(ports, types.ProtoUDP)
			delete(ports, types.ProtoHY2)
		}
		if len(ports) == 0 {
			continue
		}
		mapCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		e.portMapper.Refresh(mapCtx, net.IP(ip.AsSlice()), ports)
		cancel()
		return
	}
}

func localInterfaceIPs() []netip.Addr {
	addrs, _ := enumerateLocalInterfaceIPs()
	return addrs
}

func enumerateLocalInterfaceIPs() ([]netip.Addr, error) {
	var out []netip.Addr
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var scanErr error
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			scanErr = err
			continue
		}
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				if ip, ok2 := netip.AddrFromSlice(ipNet.IP); ok2 {
					out = append(out, ip.Unmap())
				}
			}
		}
	}
	return out, scanErr
}
