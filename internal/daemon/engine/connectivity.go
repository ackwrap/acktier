package engine

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/nat"
	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

type stunProbeEntry struct {
	serverAddr string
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
	e.mu.RLock()
	peers := make([]*peerRuntime, 0, len(e.peersByKey))
	for _, pr := range e.peersByKey {
		peers = append(peers, pr)
	}
	e.mu.RUnlock()

	e.natDetector.ResetObservations()
	e.portMapper.Reset()
	e.selector.OnLocalNetworkChange()
	e.sendSTUNProbes()
	e.relayCli.SendServerPing()

	go func() {
		time.Sleep(50 * time.Millisecond)
		e.requestImmediateHeartbeat()

		for _, pr := range peers {
			pr.mu.Lock()
			online := pr.meta.Online
			peerKey := pr.meta.NodeKey
			pr.lastPunch = time.Time{} // bypass punch cooldown on local network switch
			pr.mu.Unlock()
			e.resetPeerPathMTU(pr)
			if !online {
				continue
			}
			e.triggerCoordinatedHolePunch(pr)
			e.probePeerCandidates(peerKey, e.selector.AllCandidates(peerKey))
		}
	}()
}

func (e *Engine) triggerCoordinatedHolePunch(pr *peerRuntime) {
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
		if err == nil {
			if e.relayCli.Send(peerKey, coordPkt) != nil {
				_ = e.sendViaPeerMesh(peerKey, coordPkt)
			}
		}

		cands := e.selector.AllCandidates(peerKey)
		e.executePunchBurst(peerKey, cands, nat.KindUnknown, 0)
	}()
}

func (e *Engine) executePunchBurst(peerKey types.PublicKey, cands []types.Endpoint, peerKind nat.Kind, peerStep int16) {
	if !e.isRunning() {
		return
	}
	cands = e.safePeerCandidates(cands)
	if !e.disableUDP && e.hub.HasProto(types.ProtoUDP) {
		udpTargets := nat.BuildUDPPunchTargets(cands, peerKind, peerStep)
		if len(udpTargets) > 12 {
			udpTargets = udpTargets[:12]
		}
		for round := 0; round < 3; round++ {
			now := time.Now().UnixNano()
			for _, addr := range udpTargets {
				ep := types.Endpoint{Proto: types.ProtoUDP, Addr: addr}
				probeID := cryptoRandUint64()
				e.selector.RecordProbeSent(peerKey, ep, probeID)
				probe, err := e.buildAuthProbe(protocol.PacketPing, peerKey, probeID, now, "")
				if err == nil {
					_ = e.sendPeerPacket(context.Background(), ep, probe)
				}
			}
			if round < 2 && len(udpTargets) > 0 {
				time.Sleep(40 * time.Millisecond)
			}
		}
	}

	e.probePeerCandidates(peerKey, cands)
}

func (e *Engine) buildAuthProbe(pktType protocol.PacketType, peerKey types.PublicKey, probeID uint64, txNano int64, obs string) ([]byte, error) {
	return protocol.EncodeAuthProbePacket(pktType, e.cryptoMgr.LocalPublicKey(), peerKey, probeID, txNano, obs, func(data []byte) ([protocol.ControlAuthTagSize]byte, error) {
		return e.cryptoMgr.SignControl(peerKey, data)
	})
}

// onAuthenticatedInboundDirectRx refreshes LastRx if srcEp is ALREADY round-trip verified;
// otherwise it dispatches an immediate bound Ping probe so dynamic NAT pinholes verify in 1 RTT without trusting spoofed source IPs!
func (e *Engine) onAuthenticatedInboundDirectRx(pr *peerRuntime, peerKey types.PublicKey, srcEp types.Endpoint) {
	if pr == nil {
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
		// Send first bound challenge probe synchronously for instant 1-RTT verification, then calibrate!
		if !(srcEp.Proto.UsesUDP() && e.disableUDP) && e.hub.HasProto(srcEp.Proto) {
			probeID := cryptoRandUint64()
			e.selector.RecordProbeSent(peerKey, srcEp, probeID)
			if probe, err := e.buildAuthProbe(protocol.PacketPing, peerKey, probeID, time.Now().UnixNano(), ""); err == nil {
				_ = e.sendPeerPacket(context.Background(), srcEp, probe)
			}
		}
		go e.probePeerCalibrationBurst(peerKey, []types.Endpoint{srcEp})
	}
}

func (e *Engine) allowInboundPeerPing(pr *peerRuntime) bool {
	now := time.Now()
	pr.mu.Lock()
	defer pr.mu.Unlock()
	if now.Sub(pr.lastInboundPingWin) >= time.Second {
		pr.lastInboundPingWin = now
		pr.inboundPingCount = 1
		return true
	}
	if pr.inboundPingCount >= 32 {
		return false
	}
	pr.inboundPingCount++
	return true
}

func (e *Engine) probePeerCalibrationBurst(peerKey types.PublicKey, cands []types.Endpoint) {
	for i := 0; i < 6; i++ {
		if !e.isRunning() {
			return
		}
		e.probePeerCandidates(peerKey, cands)
		if i < 5 {
			time.Sleep(35 * time.Millisecond)
		}
	}
	time.Sleep(270 * time.Millisecond)
	if e.isRunning() {
		e.recomputeMeshRoutes()
		e.requestImmediateHeartbeat()
	}
}

func (e *Engine) probePeerCandidates(peerKey types.PublicKey, cands []types.Endpoint) {
	if !e.isRunning() {
		return
	}
	for _, ep := range e.safePeerCandidates(cands) {
		if ep.Proto.UsesUDP() && e.disableUDP {
			continue
		}
		if !e.hub.HasProto(ep.Proto) {
			continue
		}
		go func(targetEp types.Endpoint) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			probeID := cryptoRandUint64()
			e.selector.RecordProbeSent(peerKey, targetEp, probeID)
			probe, err := e.buildAuthProbe(protocol.PacketPing, peerKey, probeID, time.Now().UnixNano(), "")
			if err == nil {
				_ = e.sendPeerPacket(ctx, targetEp, probe)
			}
		}(ep)
	}
}

func (e *Engine) sendControlOrProbeToPeer(pr *peerRuntime, pkt []byte) {
	pr.mu.RLock()
	peerKey := pr.meta.NodeKey
	pr.mu.RUnlock()

	cands := e.selector.AllCandidates(peerKey)
	for _, ep := range cands {
		if ep.Proto.UsesUDP() && e.disableUDP {
			continue
		}
		if !e.hub.HasProto(ep.Proto) {
			continue
		}
		go func(targetEp types.Endpoint) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = e.sendPeerPacket(ctx, targetEp, pkt)
		}(ep)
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
	if ep.Addr == "" || (e.disableUDP && ep.Proto.UsesUDP()) {
		return 0, errors.New("invalid or disabled peer endpoint")
	}
	return e.hub.SendBatch(ctx, ep, pkts)
}

func (e *Engine) sendBoundPeerBatch(ctx context.Context, ep types.Endpoint, connID uint64, peer types.PublicKey, pkts [][]byte) (int, error) {
	if !e.isRunning() {
		return 0, errors.New("data plane is not authorized")
	}
	if ep.Addr == "" || (e.disableUDP && ep.Proto.UsesUDP()) {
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
		_, _, stunPub, _ := e.natDetector.Snapshot()
		if stunPub != "" {
			extra = append(extra, types.Endpoint{Proto: types.ProtoUDP, Addr: stunPub})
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

func (e *Engine) recordPendingSTUN(probeID uint64, serverAddr string) {
	now := time.Now()
	e.stunMu.Lock()
	for k, v := range e.pendingSTUN {
		if now.Sub(v.sentAt) > 5*time.Second {
			delete(e.pendingSTUN, k)
		}
	}
	if len(e.pendingSTUN) < 64 {
		e.pendingSTUN[probeID] = stunProbeEntry{serverAddr: serverAddr, sentAt: now}
	}
	e.stunMu.Unlock()
}

func (e *Engine) consumePendingSTUN(probeID uint64, fromAddr string) (time.Duration, bool) {
	now := time.Now()
	e.stunMu.Lock()
	defer e.stunMu.Unlock()
	ent, ok := e.pendingSTUN[probeID]
	if !ok {
		return 0, false
	}
	delete(e.pendingSTUN, probeID)
	age := now.Sub(ent.sentAt)
	if age < 0 || age > 5*time.Second || ent.serverAddr != fromAddr {
		return 0, false
	}
	return age, true
}

func (e *Engine) sendSTUNProbes() {
	if e.disableUDP || !e.hub.HasProto(types.ProtoUDP) {
		return
	}
	e.mu.RLock()
	relays := e.netMap.Relays
	e.mu.RUnlock()
	if len(relays) == 0 {
		return
	}
	r0 := relays[0]
	for _, addr := range []string{r0.STUNAddr, r0.STUNAltAddr} {
		if addr == "" {
			continue
		}
		if e.underlay != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			resolved, err := e.underlay.ResolveUDP4(ctx, addr)
			cancel()
			if err != nil {
				continue
			}
			addr = resolved
		}
		probeID := cryptoRandUint64()
		e.recordPendingSTUN(probeID, addr)
		pkt := protocol.EncodeProbePacket(protocol.PacketPing, e.cryptoMgr.LocalPublicKey(), probeID, time.Now().UnixNano(), "")
		_ = e.hub.Send(context.Background(), types.Endpoint{Proto: types.ProtoUDP, Addr: addr}, pkt)
	}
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
	var out []netip.Addr
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				if ip, ok2 := netip.AddrFromSlice(ipNet.IP); ok2 {
					out = append(out, ip.Unmap())
				}
			}
		}
	}
	return out
}
