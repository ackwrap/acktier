package engine

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/pkg/types"
)

// applyNetMap is called under sessionMu.
func (e *Engine) applyNetMap(nm types.NetMap, refreshLease bool) error {
	nm.Peers = activeMapPeers(nm.Peers)
	cfg := e.stateMgr.Get()
	exitKey := cfg.ExitNodeKey
	if exitKey.IsZero() && cfg.ExitNode != "" {
		exitKey = exitTargetKey(nm, cfg.ExitNode)
		if !exitKey.IsZero() {
			if err := e.stateMgr.Update(func(s *state.ConfigState) { s.ExitNodeKey = exitKey }); err != nil {
				return fmt.Errorf("persist exit node identity: %w", err)
			}
		}
	}
	if err := e.migratePeerTransport(cfg.PeerTransport, cfg.PeerTransports, nm.Peers); err != nil {
		log.Printf("[engine] %v", err)
		return err
	}
	if e.ownerTrust == nil {
		nm.Overlay = types.Overlay{}
	}
	e.setOverlay(nm.Overlay)
	authKeys := make([]types.PublicKey, 0, len(nm.Peers))
	for _, p := range nm.Peers {
		authKeys = append(authKeys, p.NodeKey)
	}
	e.cryptoMgr.SetAuthorizedPeers(authKeys)
	e.pktFilter.SetNodeRules(nm.PacketFilter, nm.Self, nm.Peers)
	e.dnsResolver.UpdateNetMap(nm)

	var extraRoutes []netip.Prefix
	var peersToProbe []types.PeerNode

	e.mu.Lock()
	previousExit := e.exitNodePeer
	prevPeers := e.peersByKey
	newByKey := make(map[types.PublicKey]*peerRuntime, len(nm.Peers))
	newByIP := make(map[netip.Addr]*peerRuntime, len(nm.Peers)*2)
	var newRoutes []routeEntry
	var selectedExit *peerRuntime

	for _, p := range nm.Peers {
		pr, exists := prevPeers[p.NodeKey]
		if !exists {
			pr = &peerRuntime{nodeKey: p.NodeKey}
		}

		var hasDefaultV4, hasDefaultV6 bool
		var cleanSubnets []netip.Prefix
		for _, rt := range p.ApprovedRoutes {
			masked := rt.Masked()
			if masked.Bits() == 0 {
				if masked.Addr().Is4() {
					hasDefaultV4 = true
				} else {
					hasDefaultV6 = true
				}
				continue
			}
			// Never allow approved subnet routes to shadow overlay IPs or loopback/link-local/multicast!
			if nm.Overlay.OverlapsOrSpecial(masked) {
				continue
			}
			cleanSubnets = append(cleanSubnets, masked)
			newRoutes = append(newRoutes, routeEntry{prefix: masked, peer: pr})
			extraRoutes = append(extraRoutes, masked)
		}

		pr.mu.Lock()
		pr.meta = p
		pr.hasExitV4 = hasDefaultV4
		pr.hasExitV6 = hasDefaultV6
		pr.nonDefaultSubnets = cleanSubnets
		pr.mu.Unlock()

		newCandidates := e.selector.SyncCandidates(p.NodeKey, p.Endpoints)
		if (!exists || newCandidates) && p.Online {
			peersToProbe = append(peersToProbe, p)
		}

		newByKey[p.NodeKey] = pr
		if p.IPv4.IsValid() {
			newByIP[p.IPv4] = pr
		}
		if p.IPv6.IsValid() {
			newByIP[p.IPv6] = pr
		}
		if (hasDefaultV4 || hasDefaultV6) && cfg.ExitNode != "" && !exitKey.IsZero() && p.NodeKey == exitKey {
			selectedExit = pr
		}
	}

	var revokedPeers []types.PublicKey
	for prevKey := range prevPeers {
		if _, ok := newByKey[prevKey]; !ok {
			revokedPeers = append(revokedPeers, prevKey)
			e.meshCircuits.removePeer(prevKey)
			e.relayQueues.removePeer(prevKey)
		}
	}

	e.netMap = nm
	e.peersByKey = newByKey
	e.peersByIP = newByIP
	e.routeTable = newRoutes
	e.exitNodePeer = selectedExit
	e.selfApprovedRoutes = append([]netip.Prefix(nil), nm.Self.ApprovedRoutes...)
	if refreshLease {
		e.renewControlLeaseLocked(time.Now())
	}
	e.mu.Unlock()

	for _, revoked := range revokedPeers {
		if e.ctrlProxy != nil {
			e.ctrlProxy.RemovePeer(revoked)
		}
		e.ctrlMu.Lock()
		delete(e.ctrlProxyReplyEp, revoked)
		e.ctrlMu.Unlock()
		e.hub.DisconnectBoundPeer(revoked)
	}
	if len(revokedPeers) > 0 {
		e.ctrlMu.Lock()
		for _, revoked := range revokedPeers {
			delete(e.ctrlProxyReplyEp, revoked)
		}
		e.ctrlMu.Unlock()
	}

	if previousExit != selectedExit {
		e.cancelDNSQueries()
	}
	if selectedExit != nil {
		e.exitFlows.SetPeer(selectedExit.nodeKey)
	} else {
		e.exitFlows.Reset()
	}

	// Immediately evict any Gateway NAT proxy flows whose peer was removed, route unapproved, or ACL revoked!
	e.gateway.RevalidateFlows()

	e.recomputeMeshRoutes()

	if len(nm.Relays) > 0 {
		e.natDetector.SetSTUNServers(nm.Relays[0].STUNAddr, nm.Relays[0].STUNAltAddr)
	} else {
		e.natDetector.SetSTUNServers("", "")
	}

	for _, p := range peersToProbe {
		go e.probePeerCalibrationBurst(p.NodeKey, p.Endpoints)
	}

	if nm.Self.ID != 0 {
		e.cacheControlRelays(nm)
	}
	if err := e.syncNetworkLocked(nm, extraRoutes); err != nil {
		log.Printf("[engine] configure TUN %s: %v", e.tunDev.Name(), err)
		return err
	}
	return nil
}

func (e *Engine) mapStreamLoop(ctx context.Context, serverURL, token string) {
	st := e.stateMgr.Get()
	streamURL := fmt.Sprintf("%s/api/v1/node/map/stream?nodeKey=%s", serverURL, st.NodeKey.Public().String())
	if e.ownerNetworkID != "" {
		streamURL += "&ownerNetworkId=" + e.ownerNetworkID
	}

	const initialBackoff = 300 * time.Millisecond
	backoff := initialBackoff
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		streamCtx, cancel := context.WithCancel(ctx)
		e.mu.Lock()
		if ctx.Err() == nil {
			e.mapStreamCancel = cancel
		}
		e.mu.Unlock()
		silence := time.AfterFunc(controlStreamIdleTimeout, cancel)
		req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, streamURL, nil)
		if err == nil {
			req.Header.Set("Authorization", "Bearer "+token)
			resp, err := e.httpClient.Do(req)
			if err == nil && resp.StatusCode == http.StatusOK {
				scanner := bufio.NewScanner(resp.Body)
				scanner.Buffer(make([]byte, 64*1024), types.MaxControlMessageBytes)
				for scanner.Scan() {
					if streamCtx.Err() != nil {
						break
					}
					var ev types.MapStreamEvent
					if json.Unmarshal(scanner.Bytes(), &ev) != nil || !e.acceptControlEvent(ctx, ev) {
						break
					}
					// A one-shot signed withdrawal is a successful HTTP response,
					// but only a live keepalive proves the stream is stable.
					if ev.Type == "keepalive" {
						backoff = initialBackoff
					}
					silence.Reset(controlStreamIdleTimeout)
				}
				_ = resp.Body.Close()
			} else if resp != nil {
				e.handleControlRejection(ctx, resp.StatusCode)
				_ = resp.Body.Close()
			}
		}
		silence.Stop()
		cancel()

		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 5*time.Second)
	}
}

func (e *Engine) requestImmediateHeartbeat() {
	select {
	case e.hbTriggerCh <- struct{}{}:
	default:
	}
}

func (e *Engine) sendHeartbeatOnce(ctx context.Context, serverURL, token string) {
	if !e.isRunning() {
		return
	}
	links := e.recomputeMeshRoutes()
	st := e.stateMgr.Get()
	if links == nil {
		links = []types.PeerLink{}
	}
	hb := types.HeartbeatRequest{
		NodeKey:          st.NodeKey.Public(),
		TransportPorts:   e.collectLocalTransportPorts(),
		Endpoints:        e.collectLocalEndpoints(),
		Links:            links,
		AdvertisedRoutes: st.AdvertisedRoutes,
		CanRelay:         e.effectiveCanRelay(),
		MeshSourceRoute:  true,
		ControlViaRelay:  e.controlViaRelayName(),
		OwnerNetworkID:   e.ownerNetworkID,
		NAT:              e.natDetector.Report(),
	}
	raw, _ := json.Marshal(hb)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, serverURL+"/api/v1/node/heartbeat", bytes.NewReader(raw))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	if resp, err := e.httpClient.Do(req); err == nil {
		e.handleControlRejection(ctx, resp.StatusCode)
		_ = resp.Body.Close()
	}
}

func (e *Engine) maintenanceLoop(ctx context.Context, serverURL, token string) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	go e.probeBusyPaths(ctx)
	go e.meshRTTProbeLoop(ctx)

	e.sendSTUNProbes(ctx)
	go e.refreshNATBehavior(ctx, false)
	for {
		select {
		case <-ctx.Done():
			return
		case <-e.hbTriggerCh:
			select {
			case <-ctx.Done():
				return
			case <-time.After(45 * time.Millisecond):
			}
			select {
			case <-e.hbTriggerCh:
			default:
			}
			e.sendHeartbeatOnce(ctx, serverURL, token)

		case <-ticker.C:
			e.sendSTUNProbes(ctx)
			go e.refreshNATBehavior(ctx, false)
			if e.isPortMapEnabled() {
				e.refreshPortMappings(ctx)
			}
			e.mu.RLock()
			peers := make([]types.PublicKey, 0, len(e.peersByKey))
			for k, pr := range e.peersByKey {
				pr.mu.RLock()
				online := pr.meta.Online
				pr.mu.RUnlock()
				if online {
					peers = append(peers, k)
				} else if _, _, hasDirect := e.selector.BestEndpoint(k); hasDirect {
					peers = append(peers, k)
				}
			}
			e.mu.RUnlock()
			for _, pk := range peers {
				e.probePeerCandidates(pk, e.selector.AllCandidates(pk), true)
			}
			if len(peers) != 0 {
				go e.recheckDegradedPaths(ctx, peers)
				e.schedulePathLoadProbe(ctx, peers)
			}
			e.sendHeartbeatOnce(ctx, serverURL, token)
		}
	}
}
