package engine

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/pkg/types"
)

type localNetworkSyncError struct {
	err error
}

func (e localNetworkSyncError) Error() string {
	return e.err.Error()
}

func (e localNetworkSyncError) Unwrap() error {
	return e.err
}

func isLocalNetworkSyncError(err error) bool {
	var target localNetworkSyncError
	return errors.As(err, &target)
}

const (
	mapStreamInitialBackoff = 300 * time.Millisecond
	mapStreamMaxBackoff     = 60 * time.Second
)

func defaultMapRetryJitter(backoff time.Duration) time.Duration {
	if backoff <= 0 {
		return 0
	}
	capped := min(backoff, mapStreamMaxBackoff)
	jitter := capped / 4
	if jitter <= 0 {
		return capped
	}
	// Randomize within [0.75*capped, capped] so retries stay desynchronized
	// even after reaching mapStreamMaxBackoff.
	return capped - rand.N(jitter+1)
}

func parseRetryAfter(header string, now time.Time) time.Duration {
	raw := strings.TrimSpace(header)
	if raw == "" {
		return 0
	}
	if secs, err := strconv.ParseInt(raw, 10, 64); err == nil {
		if secs <= 0 {
			return 0
		}
		const maxSecs = math.MaxInt64 / int64(time.Second)
		if secs >= maxSecs {
			return time.Duration(math.MaxInt64)
		}
		return time.Duration(secs) * time.Second
	}
	if when, err := http.ParseTime(raw); err == nil {
		d := when.Sub(now)
		if d <= 0 {
			return 0
		}
		return d
	}
	return 0
}

func (e *Engine) mapStreamRetryWait(backoff, retryAfter time.Duration) time.Duration {
	wait := backoff
	if e.mapRetryJitter != nil {
		wait = e.mapRetryJitter(backoff)
	}
	if wait > mapStreamMaxBackoff {
		wait = mapStreamMaxBackoff
	}
	if wait < 0 {
		wait = 0
	}
	if retryAfter > wait {
		wait = retryAfter
	}
	return wait
}

func (e *Engine) prepareMapConfigLocked(nm types.NetMap) (state.ConfigState, error) {
	cfg := e.stateMgr.Get()
	if err := e.migratePeerTransport(cfg.PeerTransport, cfg.PeerTransports, nm.Peers); err != nil {
		return cfg, err
	}
	if hasDefaultRoute(nm.Self.ApprovedRoutes) {
		if cfg.ExitNode != "" {
			var prevName string
			e.mu.RLock()
			prevExitPeer := e.exitNodePeer
			e.mu.RUnlock()
			if prevExitPeer != nil {
				prevExitPeer.mu.RLock()
				prevName = prevExitPeer.meta.Name
				prevExitPeer.mu.RUnlock()
			}
			if prevName == "" {
				for _, p := range nm.Peers {
					if p.NodeKey == cfg.ExitNodeKey || (cfg.ExitNodeKey.IsZero() && matchesExitTarget(p, cfg.ExitNode)) {
						prevName = p.Name
						break
					}
				}
			}
			previousExit := exitTargetLabel(cfg.ExitNode, prevName, cfg.ExitNodeKey, nm.Peers)
			if previousExit == "" {
				previousExit = cfg.ExitNode
			}
			if err := e.stateMgr.Update(func(s *state.ConfigState) {
				s.ExitNode = ""
				s.ExitNodeKey = types.PublicKey{}
				s.ExitNoFallback = false
			}); err != nil {
				return cfg, fmt.Errorf("clear conflicting global exit node: %w", err)
			}
			cfg = e.stateMgr.Get()
			e.mu.Lock()
			e.exitConflictPending = previousExit
			e.exitConflictCleared = ""
			e.mu.Unlock()
		}
	} else {
		e.mu.Lock()
		e.exitConflictCleared = ""
		e.exitConflictPending = ""
		e.mu.Unlock()
	}
	exitKey := cfg.ExitNodeKey
	if exitKey.IsZero() && cfg.ExitNode != "" {
		exitKey = exitTargetKey(nm, cfg.ExitNode)
		if !exitKey.IsZero() {
			if err := e.stateMgr.Update(func(s *state.ConfigState) { s.ExitNodeKey = exitKey }); err != nil {
				return cfg, fmt.Errorf("persist exit node identity: %w", err)
			}
			cfg.ExitNodeKey = exitKey
		}
	}
	e.syncDirectBypassFromConfig(cfg, false)
	return cfg, nil
}

// applyNetMap is called under sessionMu.
func (e *Engine) applyNetMap(nm types.NetMap, refreshLease bool) error {
	nm.Peers = activeMapPeers(nm.Peers)
	cfg, err := e.prepareMapConfigLocked(nm)
	if err != nil {
		log.Printf("[engine] apply NetMap revision %d: %v", nm.Revision, err)
		if refreshLease {
			// A local persistence error must not keep the previous policy live.
			e.suspendAuthorizationLocked()
		}
		return err
	}
	exitKey := cfg.ExitNodeKey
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
		cameOnline := !pr.meta.Online && p.Online
		pr.meta = p
		pr.hasExitV4 = hasDefaultV4
		pr.hasExitV6 = hasDefaultV6
		pr.nonDefaultSubnets = cleanSubnets
		pr.mu.Unlock()

		changedCandidates := e.selector.SyncCandidates(p.NodeKey, p.Endpoints)
		if cameOnline && !changedCandidates {
			e.selector.WakeCandidateProbes(p.NodeKey, time.Now())
		}
		if (cameOnline || changedCandidates) && p.Online {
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
		return localNetworkSyncError{err: err}
	}
	return nil
}

func (e *Engine) mapStreamLoop(ctx context.Context, serverURL, token string) {
	st := e.stateMgr.Get()
	streamURL := fmt.Sprintf("%s/api/v1/node/map/stream?nodeKey=%s", serverURL, st.NodeKey.Public().String())
	if e.ownerNetworkID != "" {
		streamURL += "&ownerNetworkId=" + e.ownerNetworkID
	}

	backoff := mapStreamInitialBackoff
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		keepalive, retryAfter := e.readControlMapStream(ctx, streamURL, token)
		if keepalive {
			backoff = mapStreamInitialBackoff
		}
		wait := e.mapStreamRetryWait(backoff, retryAfter)

		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		backoff = min(backoff*2, mapStreamMaxBackoff)
	}
}

// readControlMapStream returns whether a valid keepalive reset the reconnect
// backoff and any Retry-After delay requested by the control server. Direct
// route health additionally distinguishes early EOF after an initial snapshot
// from a normal reconnect after a sustained stream.
func (e *Engine) readControlMapStream(session context.Context, streamURL, token string) (keepalive bool, retryAfter time.Duration) {
	stream, cancel := context.WithCancelCause(session)
	defer cancel(nil)
	e.mu.Lock()
	if e.running && session.Err() == nil {
		e.mapStreamCancel = func() { cancel(context.Canceled) }
	}
	e.mu.Unlock()
	silence := time.AfterFunc(controlStreamIdleTimeout, func() { cancel(context.DeadlineExceeded) })
	defer silence.Stop()
	var a controlAttempt
	req, err := http.NewRequestWithContext(context.WithValue(stream, controlMapAttemptKey{}, &a), http.MethodGet, streamURL, nil)
	if err != nil {
		return false, 0
	}
	req.Header.Set("Authorization", "Bearer "+token)

	failed := true
	measure := true
	var validated time.Time
	const shortMapStream = 15 * time.Second // shorter than the center's first periodic keepalive
	defer func() {
		e.setControlMapPath(session, controlMapPath{})
		if session.Err() != nil || errors.Is(context.Cause(stream), context.Canceled) {
			return // Down, session replacement or a deliberate network-change reconnect.
		}
		if a.directFailed {
			e.recordDirectOutcome(a.health, true)
		} else if !a.relayed && measure {
			e.recordDirectOutcome(a.health, failed || stream.Err() != nil)
		}
	}()
	resp, err := e.httpClient.Do(req)
	if a.directFailed && a.relayed && stream.Err() == nil {
		// Date the failed setup now, not when the fallback stream eventually
		// ends (possibly hours later).
		e.recordDirectOutcome(a.health, true)
		a.directFailed = false
	}
	if err != nil {
		return false, 0
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		e.handleControlRejection(session, resp.StatusCode)
		// An explicit authorization rejection won't be fixed by another route.
		measure = resp.StatusCode >= 500
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
			retryAfter = parseRetryAfter(resp.Header.Get("Retry-After"), e.now())
		}
		return false, retryAfter
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64*1024), types.MaxControlMessageBytes)
	for scanner.Scan() && stream.Err() == nil {
		var ev types.MapStreamEvent
		if json.Unmarshal(scanner.Bytes(), &ev) != nil {
			return keepalive, 0
		}
		if !e.acceptControlEvent(session, ev) {
			measure = false
			return keepalive, 0
		}
		silence.Reset(controlStreamIdleTimeout)
		if !e.isRunning() {
			// A signed withdrawal may be one-shot, or remain subscribed for
			// reapproval. Neither case is evidence of a bad network path.
			measure = false
			validated = time.Time{}
			continue
		}
		measure = true
		if ev.Type == "netmap" {
			if validated.IsZero() {
				validated = time.Now()
			}
			if !a.relayed || a.relay != "" {
				e.setControlMapPath(session, controlMapPath{connected: true, relay: a.relay})
			}
		}
		if ev.Type == "keepalive" {
			keepalive = true
			if !a.relayed && !validated.IsZero() && time.Since(validated) >= shortMapStream {
				e.recordDirectOutcome(a.health, false)
			}
		}
	}
	failed = validated.IsZero() || time.Since(validated) < shortMapStream
	return keepalive, 0
}

func (e *Engine) requestImmediateHeartbeat() {
	select {
	case e.hbTriggerCh <- struct{}{}:
	default:
	}
}

// Engine reports are authoritative even when no routes are configured.
func reportedRoutes(routes []netip.Prefix) []netip.Prefix {
	if routes == nil {
		return []netip.Prefix{}
	}
	return routes
}

func (e *Engine) sendHeartbeatOnce(ctx context.Context, serverURL, token string) {
	e.sendHeartbeat(ctx, serverURL, token, &heartbeatLinkReport{})
}

// Owned by one maintenance loop; a new session always starts with a full report.
type heartbeatLinkReport struct {
	links      []types.PeerLink
	at         time.Time
	fields     []byte // encoded non-link fields of the last acknowledged POST
	generation uint64
}

func (r *heartbeatLinkReport) payload(links []types.PeerLink) []types.PeerLink {
	if links == nil {
		links = []types.PeerLink{}
	}
	if !r.at.IsZero() && types.CompareReportedLinks(r.links, links) == types.LinksUnchanged {
		return nil
	}
	return links
}

func (e *Engine) sendHeartbeat(ctx context.Context, serverURL, token string, report *heartbeatLinkReport) {
	if !e.isRunning() {
		return
	}
	e.recomputeMeshRoutes()
	e.ctrlMu.Lock()
	path, generation := e.controlConnectionStatus.live, e.controlConnectionStatus.generation
	e.ctrlMu.Unlock()
	if report.generation != generation {
		*report = heartbeatLinkReport{}
	}
	links := report.payload(e.collectLinks(true))
	st := e.stateMgr.Get()
	hb := types.HeartbeatRequest{
		NodeKey:          st.NodeKey.Public(),
		TransportPorts:   e.collectLocalTransportPorts(),
		Endpoints:        e.collectLocalEndpoints(),
		AdvertisedRoutes: reportedRoutes(st.AdvertisedRoutes),
		CanRelay:         e.effectiveCanRelay(),
		MeshSourceRoute:  true,
		ControlMapPath:   path.kind(),
		ControlViaRelay:  path.relay,
		OwnerNetworkID:   e.ownerNetworkID,
		NAT:              e.natDetector.Report(),
	}
	fields, err := json.Marshal(hb)
	if err != nil {
		return
	}
	if path.connected && links == nil && bytes.Equal(fields, report.fields) && time.Since(report.at) < 4*time.Minute {
		return
	}
	raw := fields
	if links != nil {
		hb.Links = links
		raw, err = json.Marshal(hb)
		if err != nil {
			return
		}
	}
	req, err := http.NewRequestWithContext(context.WithValue(ctx, controlHeartbeatKey{}, true), http.MethodPost, serverURL+"/api/v1/node/heartbeat", bytes.NewReader(raw))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := e.httpClient.Do(req)
	if err != nil {
		*report = heartbeatLinkReport{}
		return
	}
	e.handleControlRejection(ctx, resp.StatusCode)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		*report = heartbeatLinkReport{}
		return
	}
	report.fields, report.at, report.generation = fields, time.Now(), generation
	if links != nil {
		report.links = links
	}
}

func (e *Engine) maintenanceLoop(ctx context.Context, serverURL, token string) {
	e.syncPublicSTUNFallback(serverURL)
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	go e.probeBusyPaths(ctx)
	go e.meshRTTProbeLoop(ctx)
	var report heartbeatLinkReport

	e.sendSTUNProbes(ctx, false)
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
			e.sendHeartbeat(ctx, serverURL, token, &report)

		case <-ticker.C:
			if e.underlay == nil {
				e.selector.RefreshPeerNetworks(e.tunDev.Name(), nil)
			}
			e.sendSTUNProbes(ctx, false)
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
			active := peers[:0]
			for _, pk := range peers {
				if e.probeMaintenancePeer(pk, time.Now()) {
					active = append(active, pk)
				}
			}
			if len(active) != 0 {
				go e.recheckDegradedPaths(ctx, active)
				e.schedulePathLoadProbe(ctx, active)
			}
			e.sendHeartbeat(ctx, serverURL, token, &report)
		}
	}
}
