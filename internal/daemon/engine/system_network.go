package engine

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/nat"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/pkg/types"
)

// AllowUnmanagedUnderlay preserves custom transports when system capture is
// off, and prevents enabling capture with sockets the engine cannot protect.
func (e *Engine) AllowUnmanagedUnderlay() bool {
	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	if e.underlay != nil && e.underlay.Active() {
		return false
	}
	e.unmanagedUnderlay = true
	return true
}

func (e *Engine) needsPhysicalDiscovery() bool {
	if e.underlay == nil {
		return false
	}
	snap := e.underlay.Snapshot()
	return snap == nil || len(snap.Routes) == 0 || len(snap.DNS) == 0
}

func hostNeedsUnderlayDNS(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" || strings.EqualFold(host, "localhost") {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	return true
}

func (e *Engine) activeNeedsUnderlayDNS() bool {
	e.mu.RLock()
	host := e.activeControlHost
	e.mu.RUnlock()
	if host == "" {
		if serverURL := strings.TrimSpace(e.stateMgr.Get().ServerURL); serverURL != "" {
			if u, err := url.Parse(serverURL); err == nil {
				host = u.Hostname()
			}
		}
	}
	return hostNeedsUnderlayDNS(host)
}

func (e *Engine) isAcceptedDegradedGuard(err error, needsUnderlayDNS bool) bool {
	degraded, allowsUnderlay := tun.IsDegradedDNSGuardOnly(err)
	if !degraded || !e.exitCaptured || e.underlay == nil || !e.underlay.Active() {
		return false
	}
	if needsUnderlayDNS && (!allowsUnderlay || e.needsPhysicalDiscovery()) {
		return false
	}
	return true
}

func (e *Engine) preflightSystemExit(resuming bool) error {
	if device, ok := e.tunDev.(interface{ PreflightExit(bool) error }); ok {
		return device.PreflightExit(resuming)
	}
	return nil
}

func (e *Engine) prepareSystemNetworkForUp(epoch uint64, capture, needsUnderlayDNS bool) error {
	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	if e.sessionEpoch != epoch {
		return errors.New("node registration superseded by another session change")
	}
	select {
	case <-e.closedCh:
		return net.ErrClosed
	default:
	}
	e.mu.RLock()
	running := e.running
	e.mu.RUnlock()
	if running {
		return nil
	}
	if !capture {
		return e.clearSystemNetworkLocked()
	}
	if !e.exitCaptured || !e.underlay.Active() || e.needsPhysicalDiscovery() || e.networkStatusError() != nil || e.networkStatusWarning() != "" {
		return e.configureNetworkLocked(types.NetMap{}, nil, networkSyncOptions{needsUnderlayDNS: needsUnderlayDNS})
	}
	return nil
}

// syncNetworkLocked runs after a NetMap or a local exit configuration change.
// The desired default routes follow the local selection, not peer liveness.
func (e *Engine) syncNetworkLocked(nm types.NetMap, subnets []netip.Prefix) error {
	return e.syncNetworkWithOptionsLocked(nm, subnets, networkSyncOptions{needsUnderlayDNS: e.activeNeedsUnderlayDNS()})
}

type networkSyncOptions struct {
	needsUnderlayDNS  bool
	physicalRefreshed bool // The monitor already completed discovery outside sessionMu.
}

func (e *Engine) syncNetworkWithOptionsLocked(nm types.NetMap, subnets []netip.Prefix, opts networkSyncOptions) error {
	err := e.configureNetworkLocked(nm, subnets, opts)
	if err == nil && !e.exitCaptured && hasDefaultRoute(nm.Self.ApprovedRoutes) {
		e.mu.Lock()
		if e.exitConflictPending != "" {
			e.exitConflictCleared = e.exitConflictPending
			e.exitConflictPending = ""
		}
		e.mu.Unlock()
	}
	return err
}

func (e *Engine) configureNetworkLocked(nm types.NetMap, subnets []netip.Prefix, opts networkSyncOptions) error {
	cfg := e.stateMgr.Get()
	var kernelErr error
	if e.kernelGateway != nil {
		if e.exitUpstreamEnabled() {
			if err := e.kernelGateway.Sync(nil, nil, netip.Addr{}, types.Overlay{}); err != nil {
				kernelErr = fmt.Errorf("disarm kernel exit forwarding: %w", err)
			}
		} else {
			wasActive := e.kernelGateway.Active()
			e.mu.RLock()
			controlHost, _ := netip.ParseAddr(e.activeControlHost)
			e.mu.RUnlock()
			if err := e.kernelGateway.Sync(nm.Self.ApprovedRoutes, nm.PacketFilter, controlHost.Unmap(), nm.Overlay); err != nil {
				kernelErr = fmt.Errorf("configure kernel exit forwarding: %w", err)
			} else if !wasActive && e.kernelGateway.Active() {
				e.gateway.ResetFlows()
			}
		}
	}
	if system, ok := e.tunDev.(tun.SystemDevice); ok {
		err := e.syncSystemRoutesLocked(system, nm, subnets, cfg, opts.physicalRefreshed)
		err = errors.Join(err, kernelErr)
		if err != nil && e.isAcceptedDegradedGuard(err, opts.needsUnderlayDNS) {
			log.Printf("[engine] system exit active under fallback DNS guard: %v", err)
			e.setNetworkStatus(nil, err.Error(), e.exitCaptured)
			return nil
		}
		e.setNetworkStatus(err, "", e.exitCaptured)
		return err
	}
	v4, v6 := overlayAddresses(nm)
	subnets = append(overlayHostRoutes(nm), subnets...)
	if v4 == e.configuredV4 && v6 == e.configuredV6 && slices.Equal(subnets, e.configuredSubnets) {
		e.setNetworkStatus(kernelErr, "", false)
		return kernelErr
	}
	err := e.tunDev.Configure(v4, v6, subnets)
	if err == nil {
		e.configuredV4, e.configuredV6 = v4, v6
		e.configuredSubnets = slices.Clone(subnets)
	}
	err = errors.Join(err, kernelErr)
	e.setNetworkStatus(err, "", false)
	return err
}

func overlayAddresses(nm types.NetMap) (v4, v6 netip.Prefix) {
	if nm.Self.IPv4.Is4() {
		v4 = netip.PrefixFrom(nm.Self.IPv4, 32)
	}
	if nm.Self.IPv6.Is6() {
		v6 = netip.PrefixFrom(nm.Self.IPv6, 128)
	}
	return v4, v6
}

func (e *Engine) syncSystemRoutesLocked(system tun.SystemDevice, nm types.NetMap, subnets []netip.Prefix, cfg state.ConfigState, physicalRefreshed bool) error {
	capture := cfg.ExitNode != ""
	// A saved selection may be restored while another TUN owns routing. Defer
	// activation before changing addresses, sockets or DNS. Never abandon an
	// active capture or skip restoring a requested strict guard.
	if capture && !e.exitCaptured && !cfg.ExitNoFallback && !cfg.BlockDirectBypass {
		if err := e.preflightSystemExit(true); err != nil {
			return err
		}
	}
	addressPlan := e.overlayPlan()
	var conflict error
	if nm.Self.ID != 0 && addressPlan != (types.Overlay{}) && e.underlay != nil {
		if e.underlay.Snapshot() == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_, conflict = e.underlay.Refresh(ctx)
			cancel()
		}
		conflict = errors.Join(conflict, e.overlayConflict(addressPlan, e.underlay.Snapshot()))
	}
	v4, v6 := overlayAddresses(nm)
	desired := slices.Clone(subnets)
	if conflict == nil {
		desired = append(desired, overlayHostRoutes(nm)...)
	} else {
		v4, v6 = netip.Prefix{}, netip.Prefix{}
	}
	dns4, dns6 := addressPlan.DNSAddrs()
	if capture && (conflict != nil || nm.Self.ID == 0) {
		// A LAN exception can be narrower than the exit's default routes.
		// Keep the reserved resolvers in the tunnel even while it cannot answer.
		desired = append(desired, netip.PrefixFrom(dns4, 32), netip.PrefixFrom(dns6, 128))
	}
	if nm.Self.ID == 0 && capture {
		// Keep the address and routes while control authorization is absent.
		v4, v6 = e.configuredV4, e.configuredV6
	}
	if tun.IPv6Disabled(system) {
		v6 = netip.Prefix{}
	}
	var addrErr error
	if v4 != e.configuredV4 || v6 != e.configuredV6 || (capture && !e.exitCaptured && !v4.IsValid() && !v6.IsValid()) {
		if err := system.ConfigureAddresses(v4, v6); err != nil {
			if !capture {
				return err
			}
			// Keep installing fail-closed capture routes even if interface addressing fails.
			addrErr = fmt.Errorf("configure TUN addresses: %w", err)
		} else {
			e.configuredV4, e.configuredV6 = v4, v6
		}
	}
	if !capture {
		e.exitCenter = exitCenterRoutes{}
		dnsErr := e.systemDNS.Disable()
		if err := system.SyncRoutes(desired); err != nil {
			return errors.Join(dnsErr, err)
		}
		e.exitCaptured = false
		if err := errors.Join(dnsErr, e.underlay.Deactivate()); err != nil {
			return err
		}
		return conflict
	}

	plan := tun.RoutePlan{
		Prefixes:          desired,
		Exit:              true,
		AllowLAN:          cfg.AllowLANAccess,
		BlockDirectBypass: cfg.BlockDirectBypass || cfg.ExitNoFallback,
		ExitNoFallback:    cfg.ExitNoFallback,
		ExitBypass:        cfg.ExitBypass,
		UnderlayPeers:     e.collectUnderlayPeerAddrs(nm, cfg),
		Overlay:           addressPlan,
	}
	var underlayErr error
	if !e.exitCaptured || !e.underlay.Active() || e.needsPhysicalDiscovery() {
		if e.unmanagedUnderlay {
			return errors.New("system exit requires AckTier-managed underlay sockets")
		}
		if !physicalRefreshed && (!e.exitCaptured || e.needsPhysicalDiscovery()) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_, err := e.underlay.Refresh(ctx)
			cancel()
			if err != nil {
				// Cannot safely exclude physical LAN routes without verified underlay routes.
				plan.AllowLAN = false
				plan.ExitBypass = nil
				underlayErr = errors.Join(underlayErr, fmt.Errorf("discover physical routes: %w", err))
			}
		}
		if !e.underlay.Active() {
			if err := e.underlay.Activate(); err != nil {
				underlayErr = errors.Join(underlayErr, fmt.Errorf("protect underlay sockets: %w", err))
			}
		}
	}
	if physical := e.underlay.Snapshot(); physical != nil {
		plan.Physical = physical.Routes
		if underlayErr == nil && e.underlay.Active() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			center := e.exitCenter.resolve(ctx, cfg.ServerURL, e.underlay.LookupNetIP)
			cancel()
			plan.ExitBypass = slices.Concat(plan.ExitBypass, center)
		}
	} else {
		plan.AllowLAN = false
		plan.ExitBypass = nil
	}
	syncErr := system.SyncNetwork(plan)
	if syncErr == nil {
		e.exitCaptured = true
	} else if degraded, _ := tun.IsDegradedDNSGuardOnly(syncErr); degraded {
		// Capture routes and verified fallback firewall guard are both active.
		e.exitCaptured = true
	}
	// Always attempt to point system DNS into the tunnel while capture is active,
	// even when SyncNetwork returned a partial error (such as DNS guard failure).
	e.systemDNS.SetResolver(dns4)
	dnsErr := e.systemDNS.Enable(system.Name())
	return errors.Join(addrErr, underlayErr, syncErr, dnsErr, conflict)
}

func (e *Engine) clearSystemNetworkLocked() error {
	return e.clearSystemNetworkWithPolicyLocked(false)
}

func (e *Engine) clearSystemNetworkWithPolicyLocked(preserveKillSwitch bool) error {
	e.exitCenter = exitCenterRoutes{}
	if system, ok := e.tunDev.(tun.SystemDevice); ok {
		dnsErr := e.systemDNS.Disable()
		var err error
		if preserveKillSwitch {
			err = system.SyncNetwork(tun.RoutePlan{PreserveKillSwitch: true})
		} else {
			err = system.SyncRoutes(nil)
		}
		if err == nil {
			e.exitCaptured = false
			err = e.underlay.Deactivate()
		}
		err = errors.Join(dnsErr, err)
		e.setNetworkStatus(err, "", e.exitCaptured)
		return err
	}
	return e.syncNetworkLocked(types.NetMap{}, nil)
}

func (e *Engine) setNetworkStatus(err error, warning string, captured bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.systemExitActive = captured
	e.networkError = ""
	e.networkWarning = warning
	if err != nil {
		e.networkError = err.Error()
	}
}

func (e *Engine) networkStatusError() error {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.networkError != "" {
		return fmt.Errorf("configure system network: %s", e.networkError)
	}
	return nil
}

func (e *Engine) networkStatusWarning() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.networkWarning
}

const defaultExitGuardVerifyInterval = 15 * time.Second

func (e *Engine) exitGuardVerifyInterval() time.Duration {
	if e.guardVerifyInterval > 0 {
		return e.guardVerifyInterval
	}
	return defaultExitGuardVerifyInterval
}

func (e *Engine) watchSystemNetwork(runCtx context.Context) {
	go e.watchExitDNSGuard(runCtx)
	fingerprint := nat.SnapshotInterfaceFingerprint(e.tunDev.Name())
	ipv6Disabled := tun.IPv6Disabled(e.tunDev)
	e.underlay.Watch(runCtx, e.netMonInterval, func() {
		now := nat.SnapshotInterfaceFingerprint(e.tunDev.Name())
		nowIPv6Disabled := tun.IPv6Disabled(e.tunDev)
		e.refreshSystemNetwork(runCtx, false, now != fingerprint || nowIPv6Disabled != ipv6Disabled)
		fingerprint = now
		ipv6Disabled = nowIPv6Disabled
	})
}

// watchExitDNSGuard periodically re-verifies the active system exit DNS guard
// even when host NICs and routes have not changed (e.g. after a firewall reload).
func (e *Engine) watchExitDNSGuard(runCtx context.Context) {
	ticker := time.NewTicker(e.exitGuardVerifyInterval())
	defer ticker.Stop()
	for {
		select {
		case <-runCtx.Done():
			return
		case <-ticker.C:
			e.verifyExitNetwork(runCtx)
		}
	}
}

func (e *Engine) verifyExitNetwork(runCtx context.Context) {
	e.sessionMu.Lock()
	if e.controlCtx == nil || (runCtx != nil && e.controlCtx != runCtx) {
		e.sessionMu.Unlock()
		return
	}
	hasNetworkErr := e.networkStatusError() != nil
	// Recovery must process physical changes through the same path as the
	// network monitor; refreshing its shared snapshot here would consume them.
	if hasNetworkErr && e.underlay != nil {
		e.sessionMu.Unlock()
		e.refreshSystemNetwork(runCtx, false, false)
		return
	}
	defer e.sessionMu.Unlock()
	if !hasNetworkErr && e.exitConflictPending == "" && (!e.exitCaptured || e.stateMgr.Get().ExitNode == "") && (e.kernelGateway == nil || !e.kernelGateway.Active()) {
		return
	}
	e.mu.RLock()
	nm := e.netMap
	subnets := make([]netip.Prefix, 0, len(e.routeTable))
	for _, route := range e.routeTable {
		subnets = append(subnets, route.prefix)
	}
	e.mu.RUnlock()
	if err := e.syncNetworkLocked(nm, subnets); err != nil {
		log.Printf("[engine] periodic exit DNS guard verification failed: %v", err)
	}
}

func underlayEgressChanged(prev, next *underlay.Snapshot) bool {
	if prev == nil {
		return false // Establishing the initial snapshot isn't a change of uplink.
	}
	if next == nil {
		return true
	}
	return !slices.Equal(prev.Routes, next.Routes) ||
		!slices.Equal(prev.DNS, next.DNS) ||
		!slices.Equal(prev.HostDNS, next.HostDNS)
}

func (e *Engine) refreshSystemNetwork(runCtx context.Context, force, addressesChanged bool) {
	e.netRefreshMu.Lock()
	e.sessionMu.Lock()
	session := e.controlCtx
	e.sessionMu.Unlock()
	if session == nil || (runCtx != nil && session != runCtx) {
		e.netRefreshMu.Unlock()
		return
	}
	prevSnap := e.underlay.Snapshot()
	ctx, cancel := context.WithTimeout(session, 3*time.Second)
	changed, err := e.underlay.Refresh(ctx)
	cancel()
	reconnectControl := force || addressesChanged || underlayEgressChanged(prevSnap, e.underlay.Snapshot())
	e.sessionMu.Lock()
	e.netRefreshMu.Unlock()
	if e.controlCtx != session || session.Err() != nil {
		e.sessionMu.Unlock()
		return
	}
	if err != nil {
		e.setNetworkStatus(fmt.Errorf("refresh physical interfaces: %w", err), "", e.exitCaptured)
	}
	e.mu.RLock()
	nm := e.netMap
	subnets := make([]netip.Prefix, 0, len(e.routeTable))
	for _, route := range e.routeTable {
		subnets = append(subnets, route.prefix)
	}
	stream := e.mapStreamCancel
	e.mu.RUnlock()
	if err == nil && (changed || force || addressesChanged || e.networkStatusError() != nil || e.networkStatusWarning() != "") {
		if reconnectControl {
			e.exitCenter = exitCenterRoutes{}
		}
		opts := networkSyncOptions{needsUnderlayDNS: e.activeNeedsUnderlayDNS(), physicalRefreshed: true}
		if err := e.syncNetworkWithOptionsLocked(nm, subnets, opts); err != nil {
			log.Printf("[engine] synchronize network after roaming: %v", err)
		}
	} else if err == nil && e.exitCaptured {
		if err := e.systemDNS.Refresh(); err != nil {
			e.setNetworkStatus(fmt.Errorf("refresh exit DNS: %w", err), "", true)
			log.Printf("[engine] refresh exit DNS: %v", err)
		}
	}
	e.sessionMu.Unlock()
	if reconnectControl {
		if stream != nil {
			stream()
		}
		e.httpClient.CloseIdleConnections()
		e.hub.ResetConnections()
		e.relayCli.CloseCurrent()
		e.restartEndpointDiscovery()
	}
}

func (e *Engine) collectUnderlayPeerAddrs(nm types.NetMap, cfg state.ConfigState) []netip.Addr {
	seen := make(map[netip.Addr]bool)
	var out []netip.Addr
	addAddr := func(addr netip.Addr) {
		addr = addr.Unmap()
		if !addr.IsValid() || addr.IsLoopback() || seen[addr] {
			return
		}
		seen[addr] = true
		out = append(out, addr)
	}
	addHostPort := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if ap, err := netip.ParseAddrPort(raw); err == nil {
			addAddr(ap.Addr())
			return
		}
		if host, _, err := net.SplitHostPort(raw); err == nil {
			if ip, pErr := netip.ParseAddr(host); pErr == nil {
				addAddr(ip)
			}
			return
		}
		if ip, err := netip.ParseAddr(raw); err == nil {
			addAddr(ip)
		}
	}
	e.mu.RLock()
	addHostPort(e.activeControlHost)
	addHostPort(e.activeControlAddr)
	e.mu.RUnlock()
	for _, r := range nm.Relays {
		addHostPort(r.Host)
		addHostPort(r.RelayAddr)
		addHostPort(r.STUNAddr)
		addHostPort(r.STUNAltAddr)
	}
	for _, p := range nm.Peers {
		for _, ep := range p.Endpoints {
			addHostPort(ep.Addr)
		}
	}
	e.appendDirectBypassUnderlayAddrs(cfg, addAddr, addHostPort)
	return out
}
