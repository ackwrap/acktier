package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/crypto"
	"github.com/ackwrap/acktier/internal/daemon/gossip"
	"github.com/ackwrap/acktier/internal/daemon/nat"
	"github.com/ackwrap/acktier/internal/daemon/rendezvous"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

// commitAdminLocked persists one immutable candidate before publishing it.
// All administrative writers, including beacon callbacks, hold sessionMu.
func (e *Engine) commitAdminLocked(rt *decentralizedRuntime, admin *gossip.LocalAdmin) error {
	env, _ := admin.CurrentAuthorization()
	policy := admin.Policy()
	admissions := admin.Admissions()
	if err := e.stateMgr.Update(func(s *state.ConfigState) {
		s.Decentralized.Policy = &policy
		s.Decentralized.Authorization = &env
		s.Decentralized.Admissions = admissions
	}); err != nil {
		return fmt.Errorf("persist decentralized admin state: %w", err)
	}
	rt.mu.Lock()
	rt.admin = admin
	rt.mu.Unlock()
	return nil
}

func (e *Engine) onAdminPolicyUpdated(rt *decentralizedRuntime, env types.OwnerAuthorization, joinedKey types.PublicKey, joinedEps []types.Endpoint, announceApproval bool) error {
	_, verified, err := rt.syncer.Apply(env, e.now())
	if err != nil {
		return err
	}
	if !joinedKey.IsZero() && len(joinedEps) > 0 {
		rt.recordPeerHint(joinedKey, joinedEps, nat.KindUnknown, 0, false, e.now())
	}

	if err := e.applyDecentralizedNetMapLocked(rt); err != nil {
		return err
	}

	if announceApproval && !joinedKey.IsZero() {
		go e.publishDecentralizedBeacon(rt, rendezvous.BeaconJoinApproval, joinedKey, "")
		if len(joinedEps) > 0 {
			go e.punchPeerIPv6First(rt, joinedKey, joinedEps, nat.KindUnknown, 0)
			go e.sendPolicySnapshot(rt, env, joinedKey, joinedEps, nil)
		}
	}
	go e.publishDecentralizedBeacon(rt, rendezvous.BeaconAnnounce, types.PublicKey{}, "")
	if verified != nil {
		go e.broadcastPolicyDigest(rt, joinedKey)
	}
	return nil
}

func (e *Engine) sendInitialJoinBootstrap(rt *decentralizedRuntime) {
	if rt.ctx.Err() != nil {
		return
	}
	rt.mu.RLock()
	adminKey := rt.adminNodeKey
	adminHints := slices.Clone(rt.adminHints)
	joinCode := rt.joinCode
	rt.mu.RUnlock()

	e.publishDecentralizedBeacon(rt, rendezvous.BeaconJoinRequest, adminKey, joinCode)
	if len(adminHints) > 0 {
		e.punchEndpointsIPv6First(rt, adminKey, adminHints, nat.KindUnknown, 0, true)
	}
}

func (e *Engine) decentralizedLoop(ctx context.Context, rt *decentralizedRuntime) {
	announceTicker := time.NewTicker(decentralizedAnnounceInterval)
	joinTicker := time.NewTicker(decentralizedJoinRetryEvery)
	gossipTicker := time.NewTicker(decentralizedGossipInterval)
	defer announceTicker.Stop()
	defer joinTicker.Stop()
	defer gossipTicker.Stop()

	e.syncPublicSTUNFallback("")
	if e.isRunning() {
		e.sendSTUNProbes(ctx, false)
		go e.refreshNATBehavior(ctx, false)
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-joinTicker.C:
			if rt.hasPolicy() {
				continue
			}
			rt.mu.RLock()
			adminKey := rt.adminNodeKey
			adminHints := slices.Clone(rt.adminHints)
			joinCode := rt.joinCode
			rt.mu.RUnlock()
			e.publishDecentralizedBeacon(rt, rendezvous.BeaconJoinRequest, adminKey, joinCode)
			if len(adminHints) > 0 {
				e.sendDigestToEndpoints(rt, adminKey, adminHints)
			}
		case <-gossipTicker.C:
			if !rt.hasPolicy() {
				continue
			}
			e.renewDecentralizedLease(rt)
			e.broadcastPolicyDigest(rt, types.PublicKey{})
			e.probeDecentralizedPeers()
		case <-announceTicker.C:
			if e.underlay == nil {
				e.selector.RefreshPeerNetworks(e.tunDev.Name(), nil)
			}
			if !rt.hasPolicy() {
				continue
			}
			e.renewDecentralizedLease(rt)
			e.sendSTUNProbes(ctx, false)
			go e.refreshNATBehavior(ctx, false)
			if e.isPortMapEnabled() {
				e.refreshPortMappings(ctx)
			}
			e.publishDecentralizedBeacon(rt, rendezvous.BeaconAnnounce, types.PublicKey{}, "")
		}
	}
}

func (e *Engine) renewDecentralizedLease(rt *decentralizedRuntime) {
	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	if e.decentralized.Load() != rt || rt.ctx.Err() != nil {
		return
	}
	_, verified, ok := rt.syncer.Current()
	if !ok || verified == nil {
		return
	}
	now := e.now()
	if !verified.Snapshot.ExpiresAt.After(now) || !verified.Contains(e.cryptoMgr.LocalPublicKey()) {
		return
	}
	_, online, _ := rt.snapshotPeerHints(now)
	e.mu.RLock()
	peers := e.netMap.Peers
	e.mu.RUnlock()
	for _, p := range peers {
		_, _, direct := e.selector.BestEndpoint(p.NodeKey)
		if p.Online != (online[p.NodeKey] || direct) {
			_ = e.applyDecentralizedNetMapLocked(rt)
			break
		}
	}
	e.mu.Lock()
	e.ownerExpiresAt = verified.Snapshot.ExpiresAt
	e.renewControlLeaseLocked(now)
	e.mu.Unlock()
}

func (e *Engine) probeDecentralizedPeers() {
	e.mu.RLock()
	peers := make([]types.PublicKey, 0, len(e.peersByKey))
	for k := range e.peersByKey {
		peers = append(peers, k)
	}
	e.mu.RUnlock()
	for _, pk := range peers {
		e.probeMaintenancePeer(pk, time.Now())
	}
}

func (e *Engine) publishDecentralizedBeacon(rt *decentralizedRuntime, kind rendezvous.BeaconKind, target types.PublicKey, joinCode string) {
	if rt == nil || rt.ctx.Err() != nil || rt.provider == nil {
		return
	}
	selfPub := e.cryptoMgr.LocalPublicKey()
	localKind, localStep, _, _ := e.natDetector.Snapshot()
	sortedEps := SortCandidatesIPv6First(e.collectLocalEndpoints())
	hints := make([]rendezvous.EndpointHint, 0, len(sortedEps))
	for _, ep := range sortedEps {
		ip, hasIP := parseEndpointIP(ep.Addr)
		hints = append(hints, rendezvous.EndpointHint{
			Proto: string(ep.Proto),
			Addr:  ep.Addr,
			IPv6:  hasIP && ip.Is6(),
			LAN:   ep.IsLAN,
		})
	}

	rt.mu.RLock()
	netID := rt.networkID
	hostname := rt.hostname
	rt.mu.RUnlock()

	var targetStr string
	if !target.IsZero() {
		targetStr = target.String()
	}
	if kind == rendezvous.BeaconJoinRequest {
		var err error
		joinCode, err = e.cryptoMgr.SealJoinCode(target, netID, hostname, joinCode)
		if err != nil {
			return
		}
	}
	b := rendezvous.Beacon{
		Version:       1,
		Kind:          kind,
		NetworkID:     netID,
		Source:        selfPub.String(),
		Target:        targetStr,
		PolicyVersion: rt.syncer.Digest().Version,
		NATKind:       localKind.String(),
		PortStep:      localStep,
		CanRelay:      e.effectiveCanRelay(),
		SourceRoute:   true,
		Endpoints:     hints,
		JoinCode:      joinCode,
		Hostname:      hostname,
		Timestamp:     e.now().Unix(),
	}
	if kind == rendezvous.BeaconAnnounce {
		for _, link := range e.collectLinks(true) {
			b.Links = append(b.Links, rendezvous.LinkHint{Target: link.Target, Proto: link.Proto, RTT: link.RTTMillis, DatagramBudget: link.DatagramBudget})
		}
	}
	pubCtx, cancel := context.WithTimeout(rt.ctx, 5*time.Second)
	defer cancel()
	if err := rt.provider.Publish(pubCtx, b); err != nil &&
		!errors.Is(err, context.Canceled) &&
		!errors.Is(err, rendezvous.ErrRateLimited) &&
		!errors.Is(err, rendezvous.ErrProviderClosed) {
		log.Printf("[decentralized] publish %s beacon: %v", kind, err)
	}
}

func (e *Engine) handleDecentralizedBeacon(rt *decentralizedRuntime, b rendezvous.Beacon) {
	if rt == nil || rt.ctx.Err() != nil {
		return
	}
	selfPub := e.cryptoMgr.LocalPublicKey()
	srcKey, err := types.ParsePublicKey(b.Source)
	if err != nil || srcKey.IsZero() || srcKey == selfPub {
		return
	}
	if b.NetworkID != "" && b.NetworkID != rt.networkID {
		return
	}
	if b.Target != "" && b.Target != selfPub.String() {
		return
	}
	peerEps := beaconHintsToEndpoints(b.Endpoints)
	peerKind := parseNATKindString(b.NATKind)

	switch b.Kind {
	case rendezvous.BeaconJoinRequest:
		go e.handleAdminJoinRequestBeacon(rt, srcKey, b, peerEps, peerKind)

	case rendezvous.BeaconJoinApproval:
		if rt.adminNodeKey != srcKey || rt.hasPolicy() {
			return
		}
		if len(peerEps) > 0 {
			rt.recordPeerHint(srcKey, peerEps, peerKind, b.PortStep, b.CanRelay, e.now())
		}
		go func() {
			e.punchEndpointsIPv6First(rt, srcKey, peerEps, peerKind, b.PortStep, true)
		}()

	case rendezvous.BeaconAnnounce, rendezvous.BeaconPunch:
		go e.handlePeerAnnounceBeacon(rt, srcKey, b, peerEps, peerKind)
	}
}

func (e *Engine) handleAdminJoinRequestBeacon(rt *decentralizedRuntime, srcKey types.PublicKey, b rendezvous.Beacon, peerEps []types.Endpoint, peerKind nat.Kind) {
	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	if e.decentralized.Load() != rt || rt.ctx.Err() != nil || !rt.isAdmin {
		return
	}
	code, err := e.cryptoMgr.OpenJoinCode(srcKey, rt.networkID, b.Hostname, b.JoinCode)
	if err != nil {
		return
	}
	admin := rt.admin.Fork()
	approved, env, err := admin.HandleJoinRequest(srcKey, b.Hostname, code, e.now())
	if err != nil {
		return
	}
	_, active := rt.admin.CurrentAuthorization()
	// Pending nodes retry frequently. Persist the first request or policy
	// change, but do not rewrite flash just to redeliver the same approval.
	if !(approved && active.Contains(srcKey)) && !rt.admin.SamePending(srcKey, b.Hostname, code) {
		if err := e.commitAdminLocked(rt, admin); err != nil {
			log.Printf("[decentralized] record join request: %v", err)
			return
		}
	}
	if len(peerEps) > 0 {
		rt.mu.Lock()
		rt.pendingHints[srcKey] = mergeEndpoints(rt.pendingHints[srcKey], peerEps)
		rt.mu.Unlock()
		rt.recordPeerHint(srcKey, peerEps, peerKind, b.PortStep, b.CanRelay, e.now())
	}

	if !approved {
		return
	}
	if err := e.onAdminPolicyUpdated(rt, env, srcKey, peerEps, true); err != nil {
		log.Printf("[decentralized] apply auto-approved join %s: %v", srcKey.ShortString(), err)
	}
}

func (e *Engine) handlePeerAnnounceBeacon(rt *decentralizedRuntime, srcKey types.PublicKey, b rendezvous.Beacon, peerEps []types.Endpoint, peerKind nat.Kind) {
	if rt.ctx.Err() != nil {
		return
	}
	_, verified, hasPolicy := rt.syncer.Current()
	if !hasPolicy || verified == nil {
		if len(peerEps) > 0 {
			rt.mu.RLock()
			isAdminSender := !rt.adminNodeKey.IsZero() && srcKey == rt.adminNodeKey
			rt.mu.RUnlock()
			if isAdminSender {
				rt.recordPeerHint(srcKey, peerEps, peerKind, b.PortStep, b.CanRelay, e.now())
			}
		}
		return
	}
	if !verified.Contains(srcKey) {
		return
	}

	changed := rt.recordPeerHint(srcKey, peerEps, peerKind, b.PortStep, b.CanRelay, e.now())
	if b.Kind == rendezvous.BeaconAnnounce {
		rt.mu.Lock()
		h := rt.peerHints[srcKey]
		if h.sourceRoute != b.SourceRoute || !slices.Equal(h.links, b.Links) {
			h.sourceRoute, h.links = b.SourceRoute, slices.Clone(b.Links)
			changed = true
		}
		rt.mu.Unlock()
	}
	e.sessionMu.Lock()
	env, current, ok := rt.syncer.Current()
	if e.decentralized.Load() != rt || !ok || !current.Contains(srcKey) || !current.Contains(e.cryptoMgr.LocalPublicKey()) {
		e.sessionMu.Unlock()
		return
	}
	if len(peerEps) > 0 {
		e.selector.SetCandidates(srcKey, peerEps)
	}
	if changed {
		_ = e.applyDecentralizedNetMapLocked(rt)
	}
	e.sessionMu.Unlock()

	localVer := current.Checkpoint.Version
	if b.PolicyVersion > localVer && len(peerEps) > 0 {
		e.sendDigestToEndpoints(rt, srcKey, peerEps)
	} else if b.PolicyVersion < localVer && len(peerEps) > 0 {
		e.sendPolicySnapshot(rt, env, srcKey, peerEps, nil)
	}

	if len(peerEps) > 0 {
		e.punchPeerIPv6First(rt, srcKey, peerEps, peerKind, b.PortStep)
	}
}

func (e *Engine) punchPeerIPv6First(rt *decentralizedRuntime, peerKey types.PublicKey, peerEps []types.Endpoint, peerKind nat.Kind, peerStep int16) {
	e.punchEndpointsIPv6First(rt, peerKey, peerEps, peerKind, peerStep, false)
}

func (e *Engine) punchEndpointsIPv6First(rt *decentralizedRuntime, peerKey types.PublicKey, peerEps []types.Endpoint, peerKind nat.Kind, peerStep int16, sendDigest bool) {
	if rt == nil || rt.ctx.Err() != nil || len(peerEps) == 0 {
		return
	}
	localKind, _, _, _ := e.natDetector.Snapshot()
	localHasV6 := HasPublicIPv6Endpoint(e.collectLocalEndpoints())
	peerHasV6 := HasPublicIPv6Endpoint(peerEps)
	if DiagnoseDirectBlock(localHasV6, peerHasV6, localKind, peerKind, false) == DirectBlockDualIPv4SymmetricNAT {
		return
	}
	if !sendDigest && !peerKey.IsZero() && !rt.allowPunch(peerKey, e.now()) {
		return
	}

	lan, ipv6, ipv4 := SplitPunchStages(peerEps)
	stage1 := make([]types.Endpoint, 0, len(lan)+len(ipv6))
	stage1 = append(stage1, lan...)
	stage1 = append(stage1, ipv6...)

	fireStage := func(cands []types.Endpoint) {
		if len(cands) == 0 {
			return
		}
		if sendDigest || !e.isRunning() || peerKey.IsZero() || e.getPeerRuntime(peerKey) == nil {
			e.sendDigestToEndpoints(rt, peerKey, cands)
			return
		}
		e.executePunchBurst(peerKey, cands, peerKind, peerStep, true)
	}

	if len(stage1) > 0 {
		fireStage(stage1)
	}
	if len(ipv4) == 0 {
		return
	}
	if len(stage1) > 0 {
		timer := time.NewTimer(decentralizedStage2Delay)
		defer timer.Stop()
		select {
		case <-rt.ctx.Done():
			return
		case <-timer.C:
		}
		if !peerKey.IsZero() {
			if _, _, hasDirect := e.selector.BestEndpoint(peerKey); hasDirect {
				return
			}
		}
	}
	fireStage(ipv4)
}

func (e *Engine) handlePolicyDigestPacket(pkt []byte, srcEp types.Endpoint, srcMode incomingSource, relaySrc types.PublicKey, ret returnRoute) {
	rt := e.decentralized.Load()
	if rt == nil || rt.ctx.Err() != nil {
		return
	}
	if len(pkt) != protocol.PolicyDigestPacketSize+crypto.GossipOverhead {
		return
	}
	frame, err := e.cryptoMgr.OpenGossip(rt.networkID, pkt)
	if err != nil {
		return
	}
	digestPkt, err := protocol.DecodePolicyDigest(frame)
	if err != nil {
		return
	}
	senderKey := types.PublicKey(digestPkt.SenderKey)
	localPub := e.cryptoMgr.LocalPublicKey()
	if senderKey.IsZero() || senderKey == localPub {
		return
	}
	if srcMode != sourceDirect && relaySrc != senderKey {
		return
	}

	env, verified, ok := rt.syncer.Current()
	if !ok || verified == nil || !verified.Contains(senderKey) {
		return
	}

	localVer := verified.Checkpoint.Version
	switch {
	case digestPkt.Version < localVer:
		go func() {
			if srcMode == sourceDirect && srcEp.Addr != "" {
				e.sendPolicySnapshot(rt, env, senderKey, []types.Endpoint{srcEp}, nil)
				return
			}
			e.sendPolicySnapshot(rt, env, senderKey, nil, e.policyMeshSender(rt, senderKey, ret))
		}()
	case digestPkt.Version > localVer:
		go func() {
			if srcMode == sourceDirect && srcEp.Addr != "" {
				e.sendDigestToEndpoints(rt, senderKey, []types.Endpoint{srcEp})
				return
			}
			if send := e.policyMeshSender(rt, senderKey, ret); send != nil {
				if frame := e.buildLocalPolicyDigestFrame(rt, senderKey); frame != nil {
					send(frame)
				}
			}
		}()
	}
}

func (e *Engine) handlePolicySnapshotPacket(pkt []byte, srcEp types.Endpoint) {
	rt := e.decentralized.Load()
	if rt == nil || rt.ctx.Err() != nil {
		return
	}
	frame, err := e.cryptoMgr.OpenGossip(rt.networkID, pkt)
	if err != nil {
		return
	}
	chunk, err := protocol.DecodePolicySnapshotChunk(frame)
	if err != nil {
		return
	}
	senderKey := types.PublicKey(chunk.SenderKey)
	if senderKey.IsZero() || senderKey == e.cryptoMgr.LocalPublicKey() {
		return
	}
	assembled, complete, err := rt.reassembler.Add(chunk, e.now())
	if err != nil || !complete {
		return
	}

	var env types.OwnerAuthorization
	if err := json.Unmarshal(assembled, &env); err != nil {
		return
	}
	go e.applyVerifiedDecentralizedUpdate(rt, env, senderKey, srcEp)
}

func (e *Engine) applyVerifiedDecentralizedUpdate(rt *decentralizedRuntime, env types.OwnerAuthorization, senderKey types.PublicKey, srcEp types.Endpoint) {
	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	if e.decentralized.Load() != rt || rt.ctx.Err() != nil {
		return
	}
	updated, verified, err := rt.syncer.ApplyAndPersist(env, e.now(), func() error {
		return e.stateMgr.Update(func(s *state.ConfigState) {
			s.Decentralized.Authorization = &env
			s.Decentralized.PendingInvite = ""
			// A newer independently signed policy supersedes our local signing source.
			s.Decentralized.IsAdmin = false
			s.Decentralized.Policy = nil
			s.Decentralized.Admissions = gossip.Admissions{}
		})
	})
	if err != nil || !updated {
		return
	}
	rt.mu.Lock()
	rt.isAdmin, rt.admin, rt.joinCode = false, nil, ""
	rt.mu.Unlock()
	applyErr := e.applyDecentralizedNetMapLocked(rt)
	if applyErr != nil {
		log.Printf("[decentralized] apply NetMap v%d: %v", verified.Checkpoint.Version, applyErr)
		return
	}

	if verified == nil || !verified.Contains(e.cryptoMgr.LocalPublicKey()) {
		return
	}
	go e.publishDecentralizedBeacon(rt, rendezvous.BeaconAnnounce, types.PublicKey{}, "")
	go e.broadcastPolicyDigest(rt, senderKey)
	if !senderKey.IsZero() && srcEp.Addr != "" {
		go e.probePeerCandidates(senderKey, []types.Endpoint{srcEp}, false)
	}
}

func (e *Engine) buildLocalPolicyDigestFrame(rt *decentralizedRuntime, peer types.PublicKey) []byte {
	d := rt.syncer.Digest()
	pub := e.cryptoMgr.LocalPublicKey()
	frame := protocol.EncodePolicyDigest([32]byte(pub), d.Version, digestStringToBytes(d.Digest))
	sealed, _ := e.cryptoMgr.SealGossip(peer, rt.networkID, frame)
	return sealed
}

func (e *Engine) broadcastPolicyDigest(rt *decentralizedRuntime, exclude types.PublicKey) {
	if rt == nil || rt.ctx.Err() != nil {
		return
	}
	_, verified, ok := rt.syncer.Current()
	if !ok || verified == nil {
		return
	}
	selfPub := e.cryptoMgr.LocalPublicKey()
	for _, m := range verified.Snapshot.Members {
		if m.NodeKey == selfPub || (!exclude.IsZero() && m.NodeKey == exclude) {
			continue
		}
		e.sendDigestToPeer(rt, m.NodeKey)
	}
}

func (e *Engine) sendDigestToPeer(rt *decentralizedRuntime, peerKey types.PublicKey) {
	if rt == nil || rt.ctx.Err() != nil {
		return
	}
	frame := e.buildLocalPolicyDigestFrame(rt, peerKey)
	if frame == nil {
		return
	}
	cands := mergeEndpoints(e.selector.AllCandidates(peerKey), rt.peerHintEndpoints(peerKey))
	for _, ep := range cands {
		if (e.disableUDP && ep.Proto.UsesUDP()) || !e.hub.HasProto(ep.Proto) || !e.selector.AllowCandidateFanout(peerKey, ep) {
			continue
		}
		e.sendDecentralizedWireFrame(rt.ctx, ep, frame)
	}
	if e.isRunning() {
		_ = e.sendPeerMeshPacket(rt.ctx, peerKey, frame, 0)
	}
}

func (e *Engine) sendDigestToEndpoints(rt *decentralizedRuntime, peer types.PublicKey, eps []types.Endpoint) {
	if rt == nil || rt.ctx.Err() != nil || len(eps) == 0 {
		return
	}
	frame := e.buildLocalPolicyDigestFrame(rt, peer)
	if frame == nil {
		return
	}
	for _, ep := range SortCandidatesIPv6First(eps) {
		e.sendDecentralizedWireFrame(rt.ctx, ep, frame)
	}
}

// Resolve once, while membership and the incoming return trail are available.
func (e *Engine) policyMeshSender(rt *decentralizedRuntime, peer types.PublicKey, ret returnRoute) func([]byte) {
	plan, ok := e.resolveReturnMeshPlan(peer, ret)
	if !ok {
		plan, _, ok = e.resolveOutboundMeshPlan(peer)
	}
	if !ok {
		return nil
	}
	return func(frame []byte) {
		ctx, cancel := context.WithTimeout(rt.ctx, 2*time.Second)
		defer cancel()
		_ = e.sendMeshHopWithRetry(ctx, plan.nextHop, plan.proto, plan.endpoint, e.outboundMeshFrame(plan, frame), nil)
	}
}

func (e *Engine) sendPolicySnapshot(rt *decentralizedRuntime, env types.OwnerAuthorization, peer types.PublicKey, eps []types.Endpoint, sendMesh func([]byte)) {
	if rt == nil || rt.ctx.Err() != nil || (sendMesh == nil && len(eps) == 0) {
		return
	}
	payload, err := json.Marshal(env)
	if err != nil {
		return
	}
	var snapshot struct {
		Version uint64 `json:"version"`
	}
	if json.Unmarshal(env.Payload, &snapshot) != nil {
		return
	}
	ver := snapshot.Version
	pub := [32]byte(e.cryptoMgr.LocalPublicKey())

	udpFrames, err := protocol.EncodePolicySnapshotChunks(pub, ver, payload, protocol.MaxPolicyChunkPayload)
	if err != nil {
		return
	}
	seal := func(frames [][]byte) [][]byte {
		for i, f := range frames {
			sealed, err := e.cryptoMgr.SealGossip(peer, rt.networkID, f)
			if err != nil {
				return nil
			}
			frames[i] = sealed
		}
		return frames
	}
	udpFrames = seal(udpFrames)
	if sendMesh != nil {
		for _, f := range udpFrames {
			if rt.ctx.Err() != nil {
				return
			}
			sendMesh(f)
		}
	}
	var streamFrames [][]byte
	for _, ep := range SortCandidatesIPv6First(eps) {
		frames := udpFrames
		if !ep.Proto.UsesUDP() {
			if streamFrames == nil {
				if sf, sErr := protocol.EncodePolicySnapshotChunks(pub, ver, payload, protocol.MaxFrameSize-protocol.PolicySnapshotHeaderSize-crypto.GossipOverhead); sErr == nil {
					streamFrames = seal(sf)
				} else {
					streamFrames = udpFrames
				}
			}
			frames = streamFrames
		}
		for _, f := range frames {
			e.sendDecentralizedWireFrame(rt.ctx, ep, f)
		}
	}
}

func (e *Engine) sendDecentralizedWireFrame(ctx context.Context, raw types.Endpoint, pkt []byte) {
	ep, ok := e.selector.SanitizeEndpoint(raw)
	if !ok || (e.disableUDP && ep.Proto.UsesUDP()) || !e.hub.HasProto(ep.Proto) {
		return
	}
	sCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_ = e.hub.Send(sCtx, ep, pkt)
}

func (e *Engine) peerNATKindForStatus(p types.PeerNode) nat.Kind {
	if rt := e.decentralized.Load(); rt != nil {
		if k := rt.peerNATKind(p.NodeKey); k != nat.KindUnknown {
			return k
		}
	}
	if k := parseNATKindString(p.NAT.Type); k != nat.KindUnknown {
		return k
	}
	switch p.NAT.Mapping {
	case types.NATMappingDependent:
		return nat.KindSymmetric
	case types.NATMappingNoReply:
		return nat.KindUDPBlocked
	case types.NATMappingPublic:
		return nat.KindPublic
	case types.NATMappingIndependent:
		return nat.KindCone
	default:
		return nat.KindUnknown
	}
}

func parseNATKindString(s string) nat.Kind {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "symmetric":
		return nat.KindSymmetric
	case "udp-blocked", "no-reply":
		return nat.KindUDPBlocked
	case "open-public", "public-address":
		return nat.KindPublic
	case "cone", "full-cone", "address-restricted-cone", "port-restricted-cone":
		return nat.KindCone
	default:
		return nat.KindUnknown
	}
}

func natKindToReport(k nat.Kind) types.NATReport {
	switch k {
	case nat.KindSymmetric:
		return types.NATReport{Type: "symmetric", Mapping: types.NATMappingDependent}
	case nat.KindUDPBlocked:
		return types.NATReport{Type: "no-reply", Mapping: types.NATMappingNoReply}
	case nat.KindPublic:
		return types.NATReport{Type: "public-address", Mapping: types.NATMappingPublic}
	case nat.KindCone:
		return types.NATReport{Type: "cone", Mapping: types.NATMappingIndependent}
	default:
		return types.NATReport{}
	}
}

func beaconHintsToEndpoints(hints []rendezvous.EndpointHint) []types.Endpoint {
	if len(hints) == 0 {
		return nil
	}
	out := make([]types.Endpoint, 0, len(hints))
	for _, h := range hints {
		proto := types.TransportProto(strings.ToLower(strings.TrimSpace(h.Proto)))
		if !proto.Valid() {
			proto = types.ProtoUDP
		}
		addr := strings.TrimSpace(h.Addr)
		if addr == "" {
			continue
		}
		out = append(out, types.Endpoint{Proto: proto, Addr: addr, IsLAN: h.LAN})
	}
	return SortCandidatesIPv6First(out)
}

func formatAdminHints(eps []types.Endpoint) []string {
	if len(eps) == 0 {
		return nil
	}
	out := make([]string, 0, len(eps))
	for _, ep := range eps {
		if ep.Addr == "" {
			continue
		}
		if ep.Proto == types.ProtoUDP || ep.Proto == "" {
			out = append(out, ep.Addr)
		} else {
			out = append(out, string(ep.Proto)+"://"+ep.Addr)
		}
	}
	return out
}

func parseAdminHints(hints []string) []types.Endpoint {
	if len(hints) == 0 {
		return nil
	}
	out := make([]types.Endpoint, 0, len(hints))
	for _, raw := range hints {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		proto := types.ProtoUDP
		addr := raw
		if p, rest, ok := strings.Cut(raw, "://"); ok {
			tp := types.TransportProto(strings.ToLower(strings.TrimSpace(p)))
			if tp.Valid() {
				proto = tp
				addr = strings.TrimSpace(rest)
			}
		}
		if addr != "" {
			out = append(out, types.Endpoint{Proto: proto, Addr: addr})
		}
	}
	return SortCandidatesIPv6First(out)
}

func mergeEndpoints(a, b []types.Endpoint) []types.Endpoint {
	if len(a) == 0 {
		return SortCandidatesIPv6First(b)
	}
	if len(b) == 0 {
		return SortCandidatesIPv6First(a)
	}
	combined := make([]types.Endpoint, 0, len(a)+len(b))
	combined = append(combined, a...)
	combined = append(combined, b...)
	return SortCandidatesIPv6First(combined)
}

func normalizeStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func digestStringToBytes(s string) [32]byte {
	var out [32]byte
	s = strings.TrimSpace(s)
	if s == "" {
		return out
	}
	if len(s) == 64 {
		if raw, err := hex.DecodeString(s); err == nil && len(raw) == 32 {
			copy(out[:], raw)
			return out
		}
	}
	return sha256.Sum256([]byte(s))
}
