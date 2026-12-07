package control

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/internal/server/ipam"
	"github.com/ackwrap/acktier/internal/server/presence"
	"github.com/ackwrap/acktier/internal/server/relay"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/internal/server/vault"
	"github.com/ackwrap/acktier/pkg/types"
)

// tenantRuntime isolates all per-tenant coordination state, subscribers,
// managed signing state, and heartbeat rate limiting.
type tenantRuntime struct {
	server     *Server
	tenantID   string
	store      *store.FileStore
	ipam       *ipam.Allocator
	controller *controllerAuth
	keyless    *keylessJoinAuth
	revision   atomic.Uint64

	managedMu sync.Mutex
	managed   *managedOwnerSigner

	broadcastMu          sync.Mutex
	broadcastSchedMu     sync.Mutex
	broadcastTimer       *time.Timer
	metricBroadcastTimer *time.Timer

	subMu           sync.RWMutex
	lastBroadcast   presence.TenantSnapshot // protected by subMu; immutable after capture
	subscribers     map[uint64]*subscriber
	nodeSubscribers map[types.NodeID]uint64
	nodeLiveStreams map[types.NodeID]int
	offlineTimers   map[types.NodeID]*offlineGraceEntry
	mapStreamRates  map[types.NodeID]*mapStreamRateState
	liveStreams     int
	pendingStreams  int
	nextSubID       uint64

	flapMu          sync.Mutex
	nodeFlapTimes   map[types.PublicKey][]time.Time
	nodeFlapLastRev map[types.PublicKey]uint64

	mapStats mapTrafficCounters

	hbMu                sync.Mutex
	hbStates            map[types.PublicKey]*nodeHeartbeatState
	hbPersistCount      atomic.Uint64
	hbDurableWriteCount atomic.Uint64
	broadcastCount      atomic.Uint64
}

func newTenantRuntime(s *Server, tenantID string, st *store.FileStore) *tenantRuntime {
	if tenantID == "" {
		tenantID = store.DefaultTenantID
	}
	alloc := ipam.NewAllocator(ipam.DefaultIPv4Prefix, netip.Prefix{})
	for _, sn := range st.ListNodes() {
		alloc.Reserve(sn.Node.IPv4)
	}
	rt := &tenantRuntime{
		server:          s,
		tenantID:        tenantID,
		store:           st,
		ipam:            alloc,
		controller:      newControllerAuth(),
		subscribers:     make(map[uint64]*subscriber),
		nodeSubscribers: make(map[types.NodeID]uint64),
		nodeLiveStreams: make(map[types.NodeID]int),
		offlineTimers:   make(map[types.NodeID]*offlineGraceEntry),
		mapStreamRates:  make(map[types.NodeID]*mapStreamRateState),
		nodeFlapTimes:   make(map[types.PublicKey][]time.Time),
		mapStats:        mapTrafficCounters{perNode: make(map[types.PublicKey]NodeBroadcastCounts)},
		hbStates:        make(map[types.PublicKey]*nodeHeartbeatState),
	}
	rt.revision.Store(1)
	if !s.cfg.DisableKeylessJoin || (tenantID == s.defaultTenantID() && !s.cfg.CenterNodeKey.IsZero()) {
		rt.keyless = &keylessJoinAuth{challenges: newControllerAuth()}
	}
	return rt
}

// NewMultiTenantServer creates a multi-tenant control & relay server backed by ps.
func NewMultiTenantServer(cfg Config, ps *store.PlatformStore) (*Server, error) {
	if ps == nil {
		return nil, errors.New("control: platform store is required for multi-tenant server")
	}
	cfg.Platform = ps
	cfg.MultiTenant = true
	def := ps.DefaultTenant()
	if def == nil {
		return nil, errors.New("control: platform store has no default tenant")
	}
	s := NewServer(cfg, def)
	if err := s.SyncTenantQuotas(context.Background()); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// Close releases background subscriptions and stops active per-tenant timers.
func (s *Server) Close() {
	if s.unsubChanges != nil {
		s.unsubChanges()
	}
	s.tenantsMu.RLock()
	rts := make([]*tenantRuntime, 0, len(s.tenants))
	for _, rt := range s.tenants {
		rts = append(rts, rt)
	}
	s.tenantsMu.RUnlock()
	for _, rt := range rts {
		rt.stopTimers()
	}
}

// Presence returns the server's in-memory ephemeral node presence store.
func (s *Server) Presence() *presence.Store {
	return s.presence
}

func (s *Server) defaultTenantID() string {
	if s.platform != nil {
		return s.platform.DefaultTenantID()
	}
	return store.DefaultTenantID
}

func (s *Server) isMultiTenant() bool {
	return s.platform != nil
}

func (s *Server) centerNodeKeyFor(tenantID string) types.PublicKey {
	if tenantID == s.defaultTenantID() {
		return s.cfg.CenterNodeKey
	}
	return types.PublicKey{}
}

func (s *Server) tenantRuntimeFor(tenantID string) (*tenantRuntime, error) {
	tid := strings.TrimSpace(tenantID)
	if tid == "" {
		tid = s.defaultTenantID()
	}
	if s.platform == nil {
		if tid != store.DefaultTenantID {
			return nil, store.ErrTenantNotFound
		}
		return s.tenantRuntime, nil
	}

	s.tenantsMu.RLock()
	rt, ok := s.tenants[tid]
	s.tenantsMu.RUnlock()
	if ok {
		return rt, nil
	}

	st, err := s.platform.Tenant(tid)
	if err != nil {
		return nil, err
	}

	s.tenantsMu.Lock()
	if existing, ok := s.tenants[tid]; ok {
		s.tenantsMu.Unlock()
		return existing, nil
	}
	rt = newTenantRuntime(s, tid, st)
	s.tenants[tid] = rt
	s.tenantsMu.Unlock()

	if err := rt.loadManagedSigner(); err != nil {
		log.Printf("[control] load managed signer for tenant %s: %v", tid, err)
	}
	return rt, nil
}

func (s *Server) cachedTenantRuntime(tenantID string) *tenantRuntime {
	if s.platform == nil {
		if tenantID == "" || tenantID == store.DefaultTenantID {
			return s.tenantRuntime
		}
		return nil
	}
	s.tenantsMu.RLock()
	rt := s.tenants[tenantID]
	s.tenantsMu.RUnlock()
	return rt
}

func (s *Server) allActiveRuntimes() []*tenantRuntime {
	if s.platform == nil {
		return []*tenantRuntime{s.tenantRuntime}
	}
	s.tenantsMu.RLock()
	out := make([]*tenantRuntime, 0, len(s.tenants))
	for _, rt := range s.tenants {
		out = append(out, rt)
	}
	s.tenantsMu.RUnlock()
	return out
}

// SyncTenantQuotas installs existing tenant limits before serving relay connections.
func (s *Server) SyncTenantQuotas(ctx context.Context) error {
	if s.platform == nil {
		return nil
	}
	tenants, err := s.platform.ListTenants(ctx)
	if err != nil {
		return err
	}
	for _, rec := range tenants {
		s.applyTenantQuota(rec)
	}
	return nil
}

func (s *Server) applyTenantQuota(rec store.TenantRecord) {
	if s.relay == nil || rec.ID == "" {
		return
	}
	q := relay.TenantQuota{
		MaxSessions: rec.MaxNodes,
	}
	if rec.MaxRelayMbps > 0 {
		q.MaxBytesPerSec = int64(rec.MaxRelayMbps * 1_000_000 / 8)
		if q.MaxBytesPerSec < 1 {
			q.MaxBytesPerSec = 1
		}
	}
	s.relay.SetTenantQuota(rec.ID, q)
}

// suspendTenant immediately severs all active relay sessions, map streams, and
// ephemeral presence for a suspended tenant.
func (s *Server) suspendTenant(tenantID string) {
	if tenantID == "" {
		return
	}
	if s.relay != nil {
		s.relay.DisconnectTenant(tenantID)
	}
	if rt := s.cachedTenantRuntime(tenantID); rt != nil {
		rt.closeAllStreams()
	}
	if s.presence != nil {
		s.presence.DeleteTenant(tenantID)
	}
}

// evictTenant tears down runtime state for a deleted tenant.
func (s *Server) evictTenant(tenantID string) {
	if tenantID == "" {
		return
	}
	s.suspendTenant(tenantID)
	s.tenantsMu.Lock()
	rt := s.tenants[tenantID]
	delete(s.tenants, tenantID)
	s.tenantsMu.Unlock()
	if rt != nil {
		rt.stopTimers()
	}
}

func (rt *tenantRuntime) closeAllStreams() {
	rt.subMu.Lock()
	for id, entry := range rt.offlineTimers {
		entry.timer.Stop()
		delete(rt.offlineTimers, id)
	}
	targets := make([]*subscriber, 0, len(rt.subscribers))
	for id := range rt.subscribers {
		if sub := rt.removeSubscriberLocked(id); sub != nil {
			targets = append(targets, sub)
		}
	}
	rt.subMu.Unlock()
	for _, sub := range targets {
		sub.close()
	}
}

func (rt *tenantRuntime) stopTimers() {
	rt.broadcastSchedMu.Lock()
	if rt.broadcastTimer != nil {
		rt.broadcastTimer.Stop()
		rt.broadcastTimer = nil
	}
	if rt.metricBroadcastTimer != nil {
		rt.metricBroadcastTimer.Stop()
		rt.metricBroadcastTimer = nil
	}
	rt.broadcastSchedMu.Unlock()

	rt.subMu.Lock()
	for id, entry := range rt.offlineTimers {
		entry.timer.Stop()
		delete(rt.offlineTimers, id)
	}
	rt.subMu.Unlock()
}

func (s *Server) handleTenantChangeNotification(tenantID, kind string) {
	// Dispatch asynchronously so store locks are never re-entered synchronously.
	go s.processTenantChangeNotification(tenantID, kind)
}

func (s *Server) processTenantChangeNotification(tenantID, kind string) {
	if s.platform == nil || tenantID == "" {
		return
	}
	switch kind {
	case "deleted":
		s.evictTenant(tenantID)
		return
	case "tenant", "created", "resync":
		rec, err := s.platform.GetTenant(context.Background(), tenantID)
		if err != nil {
			return
		}
		if rec.Status == store.TenantStatusSuspended {
			s.suspendTenant(tenantID)
			return
		}
		s.applyTenantQuota(rec)
		if kind != "resync" {
			return
		}
	}
	// For PostgreSQL multi-replica setups, LISTEN/NOTIFY reloads remote updates
	// into the cached FileStore; refresh signer, relay auth, and topology streams.
	if s.platform.Driver() != "postgres" {
		return
	}
	rt := s.cachedTenantRuntime(tenantID)
	if rt == nil {
		return
	}
	rt.applyStoredTopologyChange(kind)
}

func (rt *tenantRuntime) applyStoredTopologyChange(kind string) {
	if key, local, ok := rt.store.RegistrationConnectivityNode(kind); ok {
		if !local && rt.isOwnerApproved(key) {
			rt.recordPerNodeTrigger(key, func(c *NodeBroadcastCounts) { c.Reasons.Registration++ })
			rt.triggerConnectivityBroadcast(key, time.Now(), false)
		}
		return
	}
	switch kind {
	case "audit", "inventory", "draft", "key", "password", "delegation", "registration-refresh":
		// Cache reload already happened. These changes are not in a NetMap.
		return
	}
	if kind == "owner" || kind == "resync" {
		if err := rt.loadManagedSigner(); err != nil {
			log.Printf("[control] reload signer on notify for tenant %s: %v", rt.tenantID, err)
		}
		rt.server.relay.RefreshTenantAuthorizations(rt.tenantID)
	}
	rt.mapStats.policyBroadcasts.Add(1)
	rt.scheduleTopologyBroadcast()
}

// wireRelayMultiTenant configures tenant-isolated relay authentication, expiry,
// and session policy refresh callbacks.
func (s *Server) wireRelayMultiTenant() {
	s.relay.SetTenantAuth(func(key types.PublicKey, token string) (string, bool) {
		tid, rawToken, ok := s.resolveTokenTenant(token)
		if !ok {
			return "", false
		}
		if !s.isTenantActive(tid) {
			return "", false
		}
		rt, err := s.tenantRuntimeFor(tid)
		if err != nil {
			return "", false
		}
		if rt.ownerSetupPending() || !rt.authenticateRawOrWrapped(key, token, rawToken) || !rt.store.OwnerAllowsRelay(key, time.Now()) {
			return "", false
		}
		return rt.tenantID, true
	})
	s.relay.SetTenantAuthExpiry(func(tid string, key types.PublicKey, now time.Time) (time.Time, bool) {
		if !s.isTenantActive(tid) {
			return time.Time{}, false
		}
		rt, err := s.tenantRuntimeFor(tid)
		if err != nil || rt.ownerSetupPending() {
			return time.Time{}, false
		}
		return rt.store.OwnerRelayExpiry(key, now)
	})
	s.relay.SetTenantSessionPolicy(func(tid string, key types.PublicKey, now time.Time) (time.Time, bool) {
		if !s.isTenantActive(tid) {
			return time.Time{}, false
		}
		rt, err := s.tenantRuntimeFor(tid)
		if err != nil || rt.ownerSetupPending() {
			return time.Time{}, false
		}
		return rt.store.OwnerRelayExpiry(key, now)
	})
}

func (s *Server) isTenantActive(tenantID string) bool {
	if s.platform == nil {
		return tenantID == "" || tenantID == store.DefaultTenantID
	}
	rec, err := s.platform.GetTenant(context.Background(), tenantID)
	return err == nil && rec.Status == store.TenantStatusActive
}

// tenantTokenTag returns a vault-valid tenant tag for tenantID so node tokens
// always conform to "ntok_<tag>_<hex>" and parse cleanly via vault.ParseTenantToken.
func (s *Server) tenantTokenTag(tenantID string) string {
	if vault.ValidateTenantID(tenantID) == nil {
		return tenantID
	}
	if s.platform != nil {
		if rec, err := s.platform.GetTenant(context.Background(), tenantID); err == nil {
			if vault.ValidateTenantID(rec.Slug) == nil {
				return rec.Slug
			}
		}
	}
	return store.DefaultTenantID
}

// wrapNodeToken adds the tenant tag prefix in multi-tenant mode while leaving
// legacy single-tenant tokens untouched.
func (s *Server) wrapNodeToken(tenantID, rawToken string) string {
	if s.platform == nil || rawToken == "" {
		return rawToken
	}
	if _, tagged := vault.ParseTenantToken(rawToken); tagged {
		return rawToken
	}
	secret, ok := strings.CutPrefix(rawToken, "ntok_")
	if !ok || len(secret) < 32 {
		return rawToken
	}
	tag := s.tenantTokenTag(tenantID)
	return "ntok_" + tag + "_" + secret
}

// unwrapTenantToken extracts the tenant tag (if present) and the underlying
// store token ("ntok_<hex>") for authentication against store.FileStore.
func unwrapTenantToken(token string) (tag string, rawToken string, tagged bool) {
	tag, ok := vault.ParseTenantToken(token)
	if !ok {
		return "", token, false
	}
	secret := strings.TrimPrefix(token, "ntok_"+tag+"_")
	return tag, "ntok_" + secret, true
}

// resolveTenantByTag maps a token tag (either tenant ID or tenant slug) to the
// canonical TenantRecord.
func (s *Server) resolveTenantByTag(ctx context.Context, tag string) (store.TenantRecord, error) {
	if s.platform == nil {
		if tag == "" || tag == store.DefaultTenantID {
			return store.TenantRecord{ID: store.DefaultTenantID, Slug: store.DefaultTenantID, Status: store.TenantStatusActive}, nil
		}
		return store.TenantRecord{}, store.ErrTenantNotFound
	}
	if rec, err := s.platform.GetTenant(ctx, tag); err == nil {
		return rec, nil
	}
	return s.platform.ResolveTenantBySlug(ctx, tag)
}

func (s *Server) resolveTokenTenant(token string) (tenantID, rawToken string, ok bool) {
	tag, unwrapped, tagged := unwrapTenantToken(token)
	if !tagged {
		return s.defaultTenantID(), token, true
	}
	rec, err := s.resolveTenantByTag(context.Background(), tag)
	if err != nil {
		return "", "", false
	}
	return rec.ID, unwrapped, true
}

func (rt *tenantRuntime) authenticateRawOrWrapped(key types.PublicKey, fullToken, rawToken string) bool {
	if _, ok := rt.store.AuthenticateNode(key, rawToken); ok {
		return true
	}
	if fullToken != rawToken {
		if _, ok := rt.store.AuthenticateNode(key, fullToken); ok {
			return true
		}
	}
	return false
}

// authenticateNodeForTenant verifies that a bearer token's tenant tag (if any)
// matches rt.tenantID, then returns the stored node and the underlying store token.
func (rt *tenantRuntime) authenticateNodeForTenant(key types.PublicKey, bearer string) (store.StoredNode, string, bool) {
	tag, rawToken, tagged := unwrapTenantToken(bearer)
	if tagged {
		rec, err := rt.server.resolveTenantByTag(context.Background(), tag)
		if err != nil || rec.ID != rt.tenantID {
			return store.StoredNode{}, "", false
		}
	}
	if sn, ok := rt.store.AuthenticateNode(key, rawToken); ok {
		return sn, rawToken, true
	}
	if bearer != rawToken {
		if sn, ok := rt.store.AuthenticateNode(key, bearer); ok {
			return sn, bearer, true
		}
	}
	return store.StoredNode{}, "", false
}

// overlayPresence applies live in-memory presence fields onto durable StoredNode copies.
func (rt *tenantRuntime) overlayPresence(records []store.StoredNode) []store.StoredNode {
	if rt.server.presence == nil {
		return records
	}
	for i := range records {
		rt.server.presence.ApplyToPeer(rt.tenantID, &records[i].Node)
	}
	return records
}

func (rt *tenantRuntime) recordRegistrationPresence(n types.PeerNode, metadataOnly, signed bool, now time.Time) bool {
	if rt.server.presence == nil || n.NodeKey.IsZero() {
		return false
	}
	var changed bool
	rt.server.presence.Update(rt.tenantID, n.NodeKey, func(p *presence.NodePresence) bool {
		legacyHintsChanged := (n.TransportPorts != nil && !transportPortsEqual(p.TransportPorts, n.TransportPorts)) ||
			(!metadataOnly && (p.ControlMapPath != "" || p.ControlViaRelay != "")) || p.PreferredRelayID != n.PreferredRelayID
		changed = !p.Online || !endpointsEqual(p.Endpoints, n.Endpoints) || p.CanRelay != n.CanRelay ||
			p.MeshSourceRoute != n.MeshSourceRoute || (!signed && legacyHintsChanged)
		p.Online = true
		p.LastSeen = now
		p.Endpoints = n.Endpoints
		if n.TransportPorts != nil {
			p.TransportPorts = n.TransportPorts
		}
		p.CanRelay = n.CanRelay
		p.MeshSourceRoute = n.MeshSourceRoute
		p.PreferredRelayID = n.PreferredRelayID
		if !metadataOnly {
			p.ControlMapPath = ""
			p.ControlViaRelay = ""
		}
		p.UpdatedAt = now
		return true
	})
	return changed
}

func (rt *tenantRuntime) ensurePresenceSeeded(n types.PeerNode) {
	if rt.server.presence == nil || n.NodeKey.IsZero() {
		return
	}
	if _, ok := rt.server.presence.Get(rt.tenantID, n.NodeKey); ok {
		return
	}
	rt.server.presence.Update(rt.tenantID, n.NodeKey, func(p *presence.NodePresence) bool {
		if !p.UpdatedAt.IsZero() {
			return false
		}
		p.LastSeen = n.LastSeen
		p.Endpoints = n.Endpoints
		p.Links = n.Links
		p.NAT = n.NAT
		p.TransportPorts = n.TransportPorts
		p.CanRelay = n.CanRelay
		p.MeshSourceRoute = n.MeshSourceRoute
		p.PreferredRelayID = n.PreferredRelayID
		return true
	})
}

func generateTenantID(slug string) string {
	if vault.ValidateTenantID(slug) == nil {
		return slug
	}
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "t-" + hex.EncodeToString(b[:])
}

func prefixesEqual(a, b []netip.Prefix) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
