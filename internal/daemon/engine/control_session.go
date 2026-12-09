package engine

import (
	"context"
	"log"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	// Reopen a silent stream promptly without treating silence as a revocation.
	controlStreamIdleTimeout = time.Minute

	// DefaultControlLeaseTTL bounds how long the last authorized NetMap can be
	// used when control is unreachable.
	DefaultControlLeaseTTL = 4 * time.Hour
)

func activeMapPeers(peers []types.PeerNode) []types.PeerNode {
	revoked := func(p types.PeerNode) bool { return p.KeyRevoked }
	if slices.ContainsFunc(peers, revoked) {
		return slices.DeleteFunc(slices.Clone(peers), revoked)
	}
	return peers
}

func (e *Engine) isOwnNetMap(nm types.NetMap) bool {
	return nm.Self.ID != 0 && !nm.Self.KeyRevoked && nm.Self.NodeKey == e.cryptoMgr.LocalPublicKey()
}

func (e *Engine) acceptControlEvent(ctx context.Context, ev types.MapStreamEvent) bool {
	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	if e.controlCtx != ctx || ctx.Err() != nil {
		return false
	}
	switch ev.Type {
	case "netmap":
		if e.requireOwner && e.ownerTrust == nil {
			e.suspendAuthorizationLocked()
			return false
		}
		if e.ownerTrust != nil {
			return e.acceptOwnerMapLocked(ev.NetMap)
		}
		if ev.NetMap == nil || ev.NetMap.OwnerNetworkID != "" || ev.NetMap.OwnerAuthorization != nil || !e.isOwnNetMap(*ev.NetMap) {
			e.suspendAuthorizationLocked()
			return false
		}
		if !e.isRunning() {
			e.clearAuthorizationLocked()
		}
		err := e.applyNetMap(*ev.NetMap, true)
		return err == nil || isLocalNetworkSyncError(err)
	case "keepalive":
		e.mu.Lock()
		defer e.mu.Unlock()
		// A heartbeat cannot renew a stale or missing snapshot.
		now := time.Now()
		until := e.controlUntil.Load()
		if ev.Revision == 0 || ev.Revision != e.netMap.Revision || until == nil || !now.Before(*until) {
			return false
		}
		e.renewControlLeaseLocked(now)
		return true
	default:
		return false
	}
}

func (e *Engine) handleControlRejection(ctx context.Context, status int) {
	// In owner mode the coordinator can refuse service, not revoke membership.
	if e.ownerTrust == nil && (status == http.StatusUnauthorized || status == http.StatusForbidden) {
		e.invalidateControlLease(ctx, false)
	}
}

func (e *Engine) watchControlLease(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.invalidateControlLease(ctx, true)
		}
	}
}

func (e *Engine) invalidateControlLease(ctx context.Context, onlyExpired bool) {
	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	if e.controlCtx != ctx {
		return
	}
	until := e.controlUntil.Load()
	if until != nil && (!onlyExpired || !time.Now().Before(*until)) {
		e.suspendAuthorizationLocked()
	}
}

// renewControlLeaseLocked publishes the deadline for a running session. The
// caller holds sessionMu and mu, so a renewal cannot overtake Down.
func (e *Engine) renewControlLeaseLocked(now time.Time) {
	if e.running {
		deadline := e.controlDeadlineLocked(now)
		e.controlUntil.Store(&deadline)
	}
}

func (e *Engine) suspendAuthorizationLocked() {
	e.updateControlMapPathLocked(controlMapPath{})
	e.mu.Lock()
	e.exitConflictPending = ""
	e.exitConflictCleared = ""
	e.mu.Unlock()
	e.clearAuthorizationLocked()
	if err := e.syncNetworkLocked(types.NetMap{}, nil); err != nil {
		log.Printf("[engine] synchronize routes after authorization loss: %v", err)
	}
}

// clearAuthorizationLocked leaves the control stream free to reconnect, but
// closes the data plane until an authenticated, current snapshot is installed.
func (e *Engine) clearAuthorizationLocked() {
	e.controlUntil.Store(nil)
	e.ownerInstalled = nil
	e.mu.Lock()
	e.ownerExpiresAt = time.Time{}
	e.peersByKey = make(map[types.PublicKey]*peerRuntime)
	e.peersByIP = make(map[netip.Addr]*peerRuntime)
	e.routeTable = nil
	e.exitNodePeer = nil
	e.selfApprovedRoutes = nil
	e.netMap = types.NetMap{}
	e.meshCircuits.reset()
	e.relayQueues.reset()
	e.mu.Unlock()
	if e.ctrlProxy != nil {
		e.ctrlProxy.Reset()
	}
	e.ctrlMu.Lock()
	clear(e.ctrlProxyReplies)
	e.ctrlMu.Unlock()

	e.ctrlMu.Lock()
	clear(e.ctrlProxyReplies)
	clear(e.bootstrapLastHS)
	e.ctrlMu.Unlock()

	e.natDetector.SetSTUNServers("", "")
	e.natDetector.ResetObservations()
	e.stunMu.Lock()
	clear(e.pendingSTUN)
	clear(e.pendingStandardSTUN)
	e.stunMu.Unlock()
	e.cryptoMgr.ResetSessions()
	e.selector.Reset()
	e.hub.ResetConnections()
	if e.ownerTrust != nil {
		// The legacy empty rule list means allow-all. Keep owner mode
		// default-deny even during a transition with packets in flight.
		e.pktFilter.SetRules([]types.FilterRule{owner.DenyAll()})
	} else {
		e.pktFilter.Reset()
	}
	e.dnsResolver.UpdateNetMap(types.NetMap{})
	e.dnsGateway.ResetFlows()
	e.cancelDNSQueries()
	e.gateway.ResetFlows()
	if e.kernelGateway != nil {
		if err := e.kernelGateway.Sync(nil, nil, netip.Addr{}, types.Overlay{}); err != nil {
			log.Printf("[engine] disable kernel exit forwarding: %v", err)
		}
	}
	e.exitFlows.Reset()
	e.returnPaths.reset()
	e.meshRouter.Recompute(nil, nil)
}
