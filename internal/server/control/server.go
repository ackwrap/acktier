package control

import (
	"bufio"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ackwrap/acktier/internal/server/ipam"
	"github.com/ackwrap/acktier/internal/server/presence"
	"github.com/ackwrap/acktier/internal/server/proxyhdr"
	"github.com/ackwrap/acktier/internal/server/relay"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/internal/server/vault"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	maxControlJSONBytes = 64 * 1024
	maxACLJSONBytes     = 256 * 1024
	maxEndpointsPerNode = 32
	maxLinksPerNode     = 256
	maxRoutesPerNode    = 64
)

// Config configures the AckTier Control & Relay Server.
type Config struct {
	AdminToken    string
	PublicHost    string          // Hostname or IP advertised in RelayNode
	RelayAddr     string          // host:port advertised for TCP/HTTPS relay
	STUNAddr      string          // Primary UDP STUN address host:port
	STUNAltAddr   string          // Secondary UDP STUN address host:port for Cone/Symmetric classification
	UseTLS        bool            // Advertise TLS requirement for Relay connections
	RequireOwner  bool            // Serve the Web console and disallow legacy admission. Production must set this.
	CenterNodeKey types.PublicKey // Optional in-process member enrolled at initial network setup.

	DisableKeylessJoin bool // Require an enrollment code even in signed-owner mode.
	DisableRelayData   bool // Keep peer signaling on the center relay, but disable data forwarding.

	ManagedSignerPath  string        // Optional private file path for center-managed signing key.
	ManagedValidFor    time.Duration // Default validity for center-managed signed snapshots (default 7d).
	ManagedRenewBefore time.Duration // Renew active managed snapshot when remaining TTL <= this (default 48h).
	ManagedRenewTick   time.Duration // Background renewal check interval (default 10m).

	// Optional multi-tenant platform settings (nil/zero keeps single-tenant mode).
	Platform       *store.PlatformStore
	Vault          *vault.Vault
	BaseDomain     string
	MultiTenant    bool
	TrustedProxies *proxyhdr.TrustedProxies
}

type subscriber struct {
	nodeID      types.NodeID
	nodeKey     types.PublicKey
	pending     bool
	ch          chan types.NetMap
	done        chan struct{}
	deadlineMu  sync.Mutex
	closed      bool
	cancelWrite func()
	once        sync.Once
}

type nodeHeartbeatState struct {
	tokens      float64
	lastRefill  time.Time
	lastPersist time.Time
}

func (sub *subscriber) close() {
	sub.once.Do(func() {
		close(sub.done)
		sub.deadlineMu.Lock()
		sub.closed = true
		cancel := sub.cancelWrite
		sub.deadlineMu.Unlock()
		if cancel != nil {
			cancel()
		}
	})
}

// Server coordinates authentication, IPAM, NetMap distribution, Admin API, and Relay upgrades.
// It embeds the default tenant's runtime so single-tenant callers and tests work unchanged.
type Server struct {
	cfg Config
	*tenantRuntime

	platform *store.PlatformStore
	vault    *vault.Vault
	presence *presence.Store
	relay    *relay.Server

	tenantsMu    sync.RWMutex
	tenants      map[string]*tenantRuntime
	unsubChanges func()

	cfUpdateMu sync.Mutex // serialize read/merge/persist/apply of admin updates
	cfMu       sync.RWMutex
	cfOverride *cfEndpointOverride
	cfTunnel   CFTunnelController

	broadcastCoalesce       time.Duration
	metricBroadcastCoalesce time.Duration
	offlineGracePeriod      time.Duration
	mapStreamRateBurst      float64
	mapStreamRateRefill     time.Duration
	nodeFlapWindow          time.Duration
	nodeFlapThreshold       int
	maxMapStreams           int
	maxDrainingStreams      int
	maxPendingStreams       int

	hbMinInterval   time.Duration
	hbBurst         float64
	hbPersistWindow time.Duration
}

func NewServer(cfg Config, st *store.FileStore) *Server {
	if st == nil && cfg.Platform != nil {
		st = cfg.Platform.DefaultTenant()
	}
	defaultTID := store.DefaultTenantID
	if cfg.Platform != nil {
		defaultTID = cfg.Platform.DefaultTenantID()
	} else if st != nil {
		defaultTID = st.TenantID()
	}

	s := &Server{
		cfg:                     cfg,
		platform:                cfg.Platform,
		vault:                   cfg.Vault,
		presence:                presence.New(),
		tenants:                 make(map[string]*tenantRuntime),
		offlineGracePeriod:      defaultOfflineGrace,
		hbMinInterval:           500 * time.Millisecond,
		hbBurst:                 4,
		hbPersistWindow:         30 * time.Second,
		broadcastCoalesce:       50 * time.Millisecond,
		metricBroadcastCoalesce: 30 * time.Second,
		mapStreamRateBurst:      defaultMapStreamRateBurst,
		mapStreamRateRefill:     defaultMapStreamRateRefill,
		nodeFlapWindow:          defaultNodeFlapWindow,
		nodeFlapThreshold:       defaultNodeFlapThreshold,
	}
	defRT := newTenantRuntime(s, defaultTID, st)
	s.tenantRuntime = defRT
	s.tenants[defaultTID] = defRT

	s.relay = relay.NewServer(func(key types.PublicKey, token string) bool {
		return !defRT.ownerSetupPending() && defRT.authenticateNodeToken(key, token) && defRT.store.OwnerAllowsRelay(key, time.Now())
	}, cfg.DisableRelayData)
	s.relay.SetAuthExpiry(func(key types.PublicKey, token string, now time.Time) (time.Time, bool) {
		if defRT.ownerSetupPending() || !defRT.authenticateNodeToken(key, token) {
			return time.Time{}, false
		}
		return defRT.store.OwnerRelayExpiry(key, now)
	})
	s.wireRelayMultiTenant()

	if s.platform != nil {
		s.unsubChanges = s.platform.SubscribeTenantChanges(s.handleTenantChangeNotification)
	}
	return s
}

func (s *Server) Relay() *relay.Server {
	return s.relay
}

func secretEqual(a, b string) bool {
	if a == "" || b == "" || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (rt *tenantRuntime) authenticateNodeToken(nodeKey types.PublicKey, token string) bool {
	_, _, ok := rt.authenticateNodeForTenant(nodeKey, token)
	return ok
}

// Handler serves the Node Control Plane and `/relay` Upgrade.
// When RequireOwner is true, Web management and `/api/v1/admin/*` are NOT mounted here
// (they return 404 on the node listener and must be served via AdminHandler on a dedicated listener).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Public health check
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		rt := s.tenantRuntime
		if s.platform != nil {
			if subRT, _, matched, ok := s.resolveHostSubdomain(w, r); matched {
				if !ok {
					return
				}
				rt = subRT
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "revision": rt.revision.Load(), "ownerSetupRequired": rt.ownerSetupPending(),
		})
	})

	// Relay connection upgrade endpoint
	mux.HandleFunc("GET /relay", s.afterOwnerSetup(s.handleRelayUpgrade))

	// Node Control Plane endpoints (each resolves its tenant before checking owner setup)
	mux.HandleFunc("POST /api/v1/node/register", s.afterOwnerSetup(s.handleNodeRegister))
	s.mountKeylessJoin(mux)
	mux.HandleFunc("POST /api/v1/node/heartbeat", s.afterOwnerSetup(s.handleNodeHeartbeat))
	mux.HandleFunc("GET /api/v1/node/map/stream", s.afterOwnerSetup(s.handleNodeMapStream))
	s.mountTrustedNodeAPI(mux)

	if !s.cfg.RequireOwner {
		// Legacy / non-owner test mode Admin API endpoints
		s.mountBearerAdmin(mux)
	}

	return s.wrapNodeProxy(mux)
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rt, ok := s.resolveControllerTenant(w, r)
		if !ok {
			return
		}
		if rt.OwnerMode() == "trusted-node" {
			writeError(w, http.StatusForbidden, "trusted node signature required")
			return
		}
		auth := extractBearer(r)
		if !secretEqual(s.cfg.AdminToken, auth) {
			writeError(w, http.StatusUnauthorized, "invalid admin token")
			return
		}
		if !s.adminTenantMatches(r, rt.tenantID) {
			writeTenantNotFoundError(w)
			return
		}
		next(w, r.WithContext(withTenantRuntime(r.Context(), rt)))
	}
}

func extractBearer(r *http.Request) string {
	hdr := r.Header.Get("Authorization")
	if len(hdr) < 7 || !strings.EqualFold(hdr[:7], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(hdr[7:])
}

func decodeBoundedJSON(w http.ResponseWriter, r *http.Request, limit int64, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	return dec.Decode(dst)
}

// buildAllowedIPs computes ONLY authorized source-IP prefixes for a peer.
// Default routes (0.0.0.0/0, ::/0) and any prefix overlapping overlay/special space are NEVER added to AllowedIPs!
func buildAllowedIPs(n types.PeerNode) []netip.Prefix {
	var out []netip.Prefix
	if n.IPv4.IsValid() {
		out = append(out, netip.PrefixFrom(n.IPv4, 32))
	}
	if n.IPv6.IsValid() {
		out = append(out, netip.PrefixFrom(n.IPv6, 128))
	}
	for _, rt := range n.ApprovedRoutes {
		if rt.Bits() > 0 && !types.OverlapsOverlayOrSpecial(rt) {
			out = append(out, rt.Masked())
		}
	}
	return out
}

func sanitizeEndpoints(in []types.Endpoint, overlay types.Overlay) []types.Endpoint {
	if len(in) == 0 {
		return nil
	}
	// Scan a bounded superset before canonical sorting so clients that send
	// endpoints in nondeterministic order still converge on the same top slice.
	if limit := maxEndpointsPerNode * 4; len(in) > limit {
		in = in[:limit]
	}
	seen := make(map[types.Endpoint]struct{}, len(in))
	out := make([]types.Endpoint, 0, min(len(in), maxEndpointsPerNode))
	for _, ep := range in {
		if !ep.Proto.Valid() {
			continue
		}
		host, portStr, err := net.SplitHostPort(strings.TrimSpace(ep.Addr))
		if err != nil {
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 {
			continue
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			continue // Only literal IP endpoints allowed (no DNS SSRF/amplification)
		}
		ip = ip.Unmap()
		if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || overlay.Contains(ip) {
			continue
		}
		clean := types.Endpoint{
			Proto: ep.Proto,
			Addr:  net.JoinHostPort(ip.String(), strconv.Itoa(port)),
			IsLAN: ep.IsLAN && ip.IsPrivate(),
		}
		if _, dup := seen[clean]; dup {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	if len(out) == 0 {
		return nil
	}
	slices.SortFunc(out, compareEndpoints)
	if len(out) > maxEndpointsPerNode {
		out = out[:maxEndpointsPerNode]
	}
	return out
}

func endpointProtoRank(p types.TransportProto) int {
	switch p {
	case types.ProtoUDP:
		return 0
	case types.ProtoHY2:
		return 1
	case types.ProtoTCP:
		return 2
	case types.ProtoAnyTLS:
		return 3
	default:
		return 4
	}
}

func compareEndpoints(a, b types.Endpoint) int {
	if a.IsLAN != b.IsLAN {
		if !a.IsLAN {
			return -1
		}
		return 1
	}
	if ra, rb := endpointProtoRank(a.Proto), endpointProtoRank(b.Proto); ra != rb {
		return ra - rb
	}
	if c := strings.Compare(string(a.Proto), string(b.Proto)); c != 0 {
		return c
	}
	return strings.Compare(a.Addr, b.Addr)
}

func (rt *tenantRuntime) disconnectNodeSessions(nodeKey types.PublicKey) {
	rt.flapMu.Lock()
	delete(rt.nodeFlapTimes, nodeKey)
	delete(rt.nodeFlapLastRev, nodeKey)
	rt.flapMu.Unlock()
	rt.server.relay.DisconnectTenantNode(rt.tenantID, nodeKey)
	if rt.server.presence != nil {
		rt.server.presence.SetOffline(rt.tenantID, nodeKey, time.Now().UTC())
	}
	rt.subMu.Lock()
	rt.cancelOfflineTimerByKeyLocked(nodeKey)
	var targets []*subscriber
	for id, sub := range rt.subscribers {
		if sub.nodeKey == nodeKey {
			targets = append(targets, rt.removeSubscriberLocked(id))
		}
	}
	rt.subMu.Unlock()
	for _, sub := range targets {
		sub.close()
	}
}

func (s *Server) handleNodeRegister(w http.ResponseWriter, r *http.Request) {
	if s.platform == nil && s.tenantRuntime.ownerSetupPending() {
		writeError(w, http.StatusServiceUnavailable, "center setup is required; configure the owner in /admin/")
		return
	}
	if subRT, _, matched, ok := s.resolveHostSubdomain(w, r); matched {
		if !ok {
			return
		}
		if subRT.ownerSetupPending() {
			writeError(w, http.StatusServiceUnavailable, "center setup is required; configure the owner in /admin/")
			return
		}
	}
	var req types.RegisterRequest
	if err := decodeBoundedJSON(w, r, maxControlJSONBytes, &req); err != nil {
		if s.tenantRuntime.ownerSetupPending() {
			writeError(w, http.StatusServiceUnavailable, "center setup is required; configure the owner in /admin/")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid or oversized json body")
		return
	}
	token := extractBearer(r)
	rt, _, ok := s.resolveNodeTenant(w, r, req.OwnerNetworkID, req.AuthKey, token)
	if !ok {
		return
	}
	if rt.ownerSetupPending() {
		writeError(w, http.StatusServiceUnavailable, "center setup is required; configure the owner in /admin/")
		return
	}
	if req.MachineKey.IsZero() || req.NodeKey.IsZero() {
		writeError(w, http.StatusBadRequest, "machineKey and nodeKey are required")
		return
	}
	centerKey := s.centerNodeKeyFor(rt.tenantID)
	if !centerKey.IsZero() && req.NodeKey == centerKey && r.Context().Value(centerNodeRequest{}) == nil {
		writeError(w, http.StatusForbidden, "the center node may only register through its local listener")
		return
	}
	if !rt.checkOwnerNetwork(w, req.OwnerNetworkID) {
		return
	}
	rawToken := token
	if token != "" {
		if tag, unwrapped, tagged := unwrapTenantToken(token); tagged {
			tagRec, err := s.resolveTenantByTag(r.Context(), tag)
			if err != nil || tagRec.ID != rt.tenantID {
				writeError(w, http.StatusForbidden, store.ErrNodeAuth.Error())
				return
			}
			rawToken = unwrapped
		}
	}
	keyless := req.KeylessProof != nil
	if keyless && !rt.checkKeylessJoin(w, r, req, rawToken) {
		return
	}
	if len(req.AdvertisedRoutes) > maxRoutesPerNode {
		req.AdvertisedRoutes = req.AdvertisedRoutes[:maxRoutesPerNode]
	}
	req.TransportPorts = sanitizeTransportPorts(req.TransportPorts)
	req.Endpoints = sanitizeEndpoints(req.Endpoints, rt.store.Overlay())
	req.Hostname = types.NormalizeHostname(req.Hostname)
	req.OS = types.NormalizeHostname(req.OS)
	if !rt.checkRegistrationKey(w, &req) {
		return
	}
	var sn store.StoredNode
	var registration store.RegistrationChange
	var err error
	if keyless {
		sn, registration, err = rt.store.RegisterKeylessNode(req)
	} else {
		sn, registration, err = rt.store.RegisterNode(req, rawToken, rt.ipam.Allocate, rt.ipam.Release)
	}
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNodeAuth), errors.Is(err, store.ErrKeyRequired):
			writeError(w, http.StatusForbidden, err.Error())
		case errors.Is(err, store.ErrTenantNodeQuota):
			writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error(), "code": "tenant_quota_exceeded"})
		case errors.Is(err, store.ErrTenantStateChanged):
			writeError(w, http.StatusConflict, err.Error())
		case errors.Is(err, store.ErrKeyConflict):
			writeError(w, http.StatusConflict, err.Error())
		case errors.Is(err, store.ErrInvalidAuthKey):
			writeError(w, http.StatusUnauthorized, "valid pre-auth key required for new node")
		case errors.Is(err, store.ErrKeylessQueueFull):
			writeError(w, http.StatusTooManyRequests, err.Error())
		case errors.Is(err, ipam.ErrPoolExhausted):
			writeError(w, http.StatusServiceUnavailable, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "could not persist node registration")
		}
		return
	}
	if oldKey := registration.ReplacedKey; !oldKey.IsZero() {
		rt.disconnectNodeSessions(oldKey)
		if s.presence != nil {
			s.presence.Delete(rt.tenantID, oldKey)
		}
	}
	metadataOnly := rawToken != "" && rawToken == sn.NodeToken && r.Header.Get("Prefer") == "return=minimal"
	presenceChanged := rt.recordRegistrationPresence(sn.Node, metadataOnly, req.OwnerNetworkID != "", time.Now().UTC())
	if req.OwnerNetworkID != "" {
		log.Printf("[control] tenant=%s registered coordination record #%d (%s)", rt.tenantID, sn.Node.ID, sn.Node.Name)
	} else {
		log.Printf("[control] tenant=%s registered node #%d (%s) -> %s", rt.tenantID, sn.Node.ID, sn.Node.Name, sn.Node.IPv4)
	}

	if !rt.redeemManagedInvitation(sn) {
		switch {
		case !registration.ReplacedKey.IsZero():
			// Peers must discard the old identity even if the new key is pending.
			rt.broadcastTopologyChange()
		case (registration.Updated || presenceChanged) && rt.isOwnerApproved(sn.Node.NodeKey):
			if registration.Updated && !registration.ConnectivityOnly {
				rt.broadcastTopologyChange()
			} else {
				rt.recordPerNodeTrigger(sn.Node.NodeKey, func(c *NodeBroadcastCounts) { c.Reasons.Registration++ })
				rt.triggerConnectivityBroadcast(sn.Node.NodeKey, time.Now(), false)
			}
		}
	}
	if metadataOnly {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	nm, ok := rt.buildNetMapFor(sn.Node.ID)
	if !ok || nm.Self.NodeKey != req.NodeKey {
		writeError(w, http.StatusForbidden, "node registration no longer current")
		return
	}
	writeJSON(w, http.StatusOK, types.RegisterResponse{
		NodeToken: s.wrapNodeToken(rt.tenantID, sn.NodeToken),
		NetMap:    nm,
	})
}

func (rt *tenantRuntime) isOwnerApproved(key types.PublicKey) bool {
	return rt.store.OwnerAllowsRelay(key, time.Now())
}

func (rt *tenantRuntime) allowHeartbeat(key types.PublicKey, now time.Time) (allowed bool, shouldPersistLastSeen bool) {
	rt.hbMu.Lock()
	defer rt.hbMu.Unlock()
	minInt := rt.server.hbMinInterval
	burst := rt.server.hbBurst
	if burst <= 0 {
		burst = 4
	}
	persistWin := rt.server.hbPersistWindow
	if persistWin <= 0 {
		persistWin = 30 * time.Second
	}
	st := rt.hbStates[key]
	if st == nil {
		st = &nodeHeartbeatState{tokens: burst, lastRefill: now}
		rt.hbStates[key] = st
	}
	if minInt > 0 {
		elapsed := now.Sub(st.lastRefill)
		if elapsed > 0 {
			st.tokens += float64(elapsed) / float64(minInt)
			if st.tokens > burst {
				st.tokens = burst
			}
			st.lastRefill = now
		}
		if st.tokens < 1.0 {
			return false, false
		}
		st.tokens -= 1.0
	}
	shouldPersistLastSeen = st.lastPersist.IsZero() || now.Sub(st.lastPersist) >= persistWin
	return true, shouldPersistLastSeen
}

func (rt *tenantRuntime) markHeartbeatPersisted(key types.PublicKey, now time.Time) {
	rt.hbMu.Lock()
	if st := rt.hbStates[key]; st != nil {
		st.lastPersist = now
	}
	rt.hbMu.Unlock()
	rt.hbPersistCount.Add(1)
}

func (s *Server) handleNodeHeartbeat(w http.ResponseWriter, r *http.Request) {
	if s.platform == nil && s.tenantRuntime.ownerSetupPending() {
		writeError(w, http.StatusServiceUnavailable, "center setup is required; configure the owner in /admin/")
		return
	}
	if subRT, _, matched, ok := s.resolveHostSubdomain(w, r); matched {
		if !ok {
			return
		}
		if subRT.ownerSetupPending() {
			writeError(w, http.StatusServiceUnavailable, "center setup is required; configure the owner in /admin/")
			return
		}
	}
	// Reject unauthenticated callers BEFORE decoding large request bodies if header is absent!
	bearer := extractBearer(r)
	if bearer == "" {
		writeError(w, http.StatusUnauthorized, "missing bearer token")
		return
	}
	var req types.HeartbeatRequest
	if err := decodeBoundedJSON(w, r, maxControlJSONBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid or oversized json")
		return
	}
	rt, _, ok := s.resolveNodeTenant(w, r, req.OwnerNetworkID, "", bearer)
	if !ok {
		return
	}
	if rt.ownerSetupPending() {
		writeError(w, http.StatusServiceUnavailable, "center setup is required; configure the owner in /admin/")
		return
	}
	if !rt.checkOwnerNetwork(w, req.OwnerNetworkID) {
		return
	}
	// Authenticate before consuming rate-limit budget so unauthenticated traffic cannot starve real nodes.
	sn, rawToken, authed := rt.authenticateNodeForTenant(req.NodeKey, bearer)
	if !authed {
		writeError(w, http.StatusUnauthorized, "unauthorized node")
		return
	}
	now := time.Now().UTC()
	allowed, persistLastSeen := rt.allowHeartbeat(req.NodeKey, now)
	if !allowed {
		writeError(w, http.StatusTooManyRequests, "heartbeat rate limit exceeded")
		return
	}

	cleanPorts := sanitizeTransportPorts(req.TransportPorts)
	cleanEps := sanitizeEndpoints(req.Endpoints, rt.store.Overlay())
	links := req.Links
	if len(links) > maxLinksPerNode {
		links = links[:maxLinksPerNode]
	}
	routes := req.AdvertisedRoutes
	if len(routes) > maxRoutesPerNode {
		routes = routes[:maxRoutesPerNode]
	}
	var natReport types.NATReport
	if req.NAT != (types.NATReport{}) {
		natReport = types.ClassifyNAT(req.NAT.Mapping, req.NAT.Filtering)
	}
	mapPath, ctrlRelay := reportedMapPath(req.ControlMapPath, req.ControlViaRelay)

	// Seed ephemeral fields from durable node on first heartbeat after restart/direct store registration.
	rt.ensurePresenceSeeded(sn.Node)

	var structuralChanged bool
	var metricChanged bool
	var metaChanged bool
	var online, relayCapability, sourceRoute, endpoints, legacyHints bool
	var linkChange types.LinkChange
	rt.subMu.Lock()
	s.presence.Update(rt.tenantID, req.NodeKey, func(p *presence.NodePresence) bool {
		portsChanged := req.TransportPorts != nil && !transportPortsEqual(p.TransportPorts, cleanPorts)
		baseline := p.Links
		if published, ok := rt.lastBroadcast[req.NodeKey]; ok {
			baseline = published.Links
		}
		linkChange = classifyLinksChange(baseline, links)
		legacyHintsChanged := portsChanged || p.PreferredRelayID != req.PreferredRelayID
		online, relayCapability, sourceRoute = !p.Online, p.CanRelay != req.CanRelay, p.MeshSourceRoute != req.MeshSourceRoute
		endpoints = !endpointsEqual(p.Endpoints, cleanEps)
		legacyHints = req.OwnerNetworkID == "" && legacyHintsChanged
		structuralChanged = online || relayCapability || sourceRoute || legacyHints || endpoints || linkChange == linkChangeStructural
		metricChanged = !structuralChanged && linkChange == linkChangeMetric
		changed := structuralChanged || metricChanged
		metaChanged = changed || legacyHintsChanged || p.NAT != natReport || p.ControlViaRelay != ctrlRelay || p.ControlMapPath != mapPath

		if req.TransportPorts != nil {
			p.TransportPorts = cleanPorts
		}
		p.Endpoints = cleanEps
		if links != nil {
			p.Links = links
		}
		p.CanRelay = req.CanRelay
		p.MeshSourceRoute = req.MeshSourceRoute
		p.PreferredRelayID = req.PreferredRelayID
		p.Online = true
		p.LastSeen = now
		p.NAT = natReport
		p.ControlViaRelay = ctrlRelay
		p.ControlMapPath = mapPath
		p.UpdatedAt = now
		return true
	})
	if nodeID := sn.Node.ID; nodeID != 0 {
		rt.cancelOfflineTimerLocked(nodeID)
		if rt.nodeSubscribers[nodeID] == 0 && s.offlineGracePeriod > 0 {
			rt.scheduleNodeOfflineLocked(nodeID, req.NodeKey)
		}
	}
	rt.subMu.Unlock()

	// Only write to durable SQLite/PG store if AdvertisedRoutes actually changed!
	routesChanged := routes != nil && !prefixesEqual(sn.Node.AdvertisedRoutes, routes)
	if routesChanged {
		wrote, err := rt.store.UpdateAdvertisedRoutes(req.NodeKey, rawToken, routes)
		if err != nil {
			if errors.Is(err, store.ErrNodeAuth) {
				writeError(w, http.StatusUnauthorized, "unauthorized node")
			} else {
				writeError(w, http.StatusInternalServerError, "could not persist heartbeat")
			}
			return
		}
		if wrote {
			rt.hbDurableWriteCount.Add(1)
		}
		routesChanged = wrote
	}

	if metaChanged || persistLastSeen || routesChanged {
		rt.markHeartbeatPersisted(req.NodeKey, now)
	}

	// Only approved nodes participate in fleet topology; coalesce rapid structural
	// bursts quickly, dampen flapping nodes, and throttle metric-only link quality updates.
	if rt.isOwnerApproved(req.NodeKey) {
		if structuralChanged || metricChanged || (routesChanged && req.OwnerNetworkID == "") {
			rt.recordPerNodeTrigger(req.NodeKey, func(c *NodeBroadcastCounts) {
				r := &c.Reasons
				if online {
					r.Online++
				}
				if endpoints {
					r.Endpoints++
				}
				if relayCapability {
					r.RelayCapability++
				}
				if sourceRoute {
					r.MeshSourceRoute++
				}
				if legacyHints {
					r.LegacyHints++
				}
				if linkChange == linkChangeStructural {
					r.LinkStructure++
				}
				if linkChange == linkChangeMetric {
					r.LinkMetrics++
				}
				if routesChanged && req.OwnerNetworkID == "" {
					r.Routes++
				}
			})
		}
		if routesChanged && req.OwnerNetworkID == "" {
			rt.triggerUnthrottledStructuralBroadcast(req.NodeKey)
		} else if structuralChanged {
			rt.triggerConnectivityBroadcast(req.NodeKey, now, false)
		} else if metricChanged {
			rt.triggerMetricBroadcast(req.NodeKey)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "revision": rt.revision.Load()})
}

func endpointsEqual(a, b []types.Endpoint) bool {
	if len(a) != len(b) {
		return false
	}
	if len(a) == 0 {
		return true
	}
	ordered := true
	for i := range a {
		if a[i] != b[i] {
			ordered = false
			break
		}
	}
	if ordered {
		return true
	}
	counts := make(map[types.Endpoint]int, len(a))
	for _, ep := range a {
		counts[ep]++
	}
	for _, ep := range b {
		n := counts[ep]
		if n == 0 {
			return false
		}
		if n == 1 {
			delete(counts, ep)
		} else {
			counts[ep] = n - 1
		}
	}
	return len(counts) == 0
}

type linkChangeKind = types.LinkChange

const (
	linkChangeNone       = types.LinksUnchanged
	linkChangeMetric     = types.LinkMetricsChanged
	linkChangeStructural = types.LinkStructureChanged
)

// classifyLinksChange separates reachability/protocol changes (structural) from
// large quality/cost shifts (metric) while filtering routine WAN jitter.
func classifyLinksChange(oldLinks, newLinks []types.PeerLink) linkChangeKind {
	return types.CompareReportedLinks(oldLinks, newLinks)
}

// linksEquivalent treats small quality changes as noise while preserving reachability and protocol changes.
func linksEquivalent(oldLinks, newLinks []types.PeerLink) bool {
	return classifyLinksChange(oldLinks, newLinks) == linkChangeNone
}

func (s *Server) handleRelayUpgrade(w http.ResponseWriter, r *http.Request) {
	if s.platform != nil {
		if rt, _, matched, ok := s.resolveHostSubdomain(w, r); matched {
			if !ok {
				return
			}
			if rt.ownerSetupPending() {
				writeError(w, http.StatusServiceUnavailable, "center setup is required; configure the owner in /admin/")
				return
			}
		}
	} else if s.tenantRuntime.ownerSetupPending() {
		writeError(w, http.StatusServiceUnavailable, "center setup is required; configure the owner in /admin/")
		return
	}

	upgrade := strings.TrimSpace(r.Header.Get("Upgrade"))
	useWebSocket := strings.EqualFold(upgrade, "websocket")
	var wsAccept string
	if useWebSocket {
		wsKey := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
		if wsKey == "" {
			writeError(w, http.StatusBadRequest, "missing Sec-WebSocket-Key")
			return
		}
		wsAccept = protocol.ComputeWebSocketAccept(wsKey)
	} else if !strings.EqualFold(upgrade, "acktier-relay") {
		writeError(w, http.StatusUpgradeRequired, "expected Upgrade: websocket or acktier-relay")
		return
	}
	releasePreAuth, ok := s.relay.AcquirePreAuth()
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "relay pre-auth capacity reached")
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		releasePreAuth()
		writeError(w, http.StatusInternalServerError, "hijacking not supported")
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		releasePreAuth()
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	var resp string
	if useWebSocket {
		resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + wsAccept + "\r\n\r\n"
	} else {
		resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: acktier-relay\r\nConnection: Upgrade\r\n\r\n"
	}
	if _, err := rw.WriteString(resp); err != nil {
		_ = conn.Close()
		releasePreAuth()
		return
	}
	if err := rw.Flush(); err != nil {
		_ = conn.Close()
		releasePreAuth()
		return
	}
	_ = conn.SetWriteDeadline(time.Time{})

	if useWebSocket {
		s.relay.ServeConnWithPreAuth(protocol.NewWebSocketConn(conn, rw.Reader, false), releasePreAuth)
		return
	}
	if rw.Reader.Buffered() > 0 {
		s.relay.ServeConnWithPreAuth(&bufferedConn{Conn: conn, r: rw.Reader}, releasePreAuth)
		return
	}
	s.relay.ServeConnWithPreAuth(conn, releasePreAuth)
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (bc *bufferedConn) Read(p []byte) (int, error) {
	return bc.r.Read(p)
}

func reportedMapPath(path, relay string) (string, string) {
	switch path {
	case "direct", "disconnected":
		return path, ""
	case "relay":
		if name := sanitizeControlViaRelay(relay); name != "" {
			return path, name
		}
	}
	return "", ""
}

func sanitizeControlViaRelay(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		if b.Len()+len(string(r)) > 64 {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
