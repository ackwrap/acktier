package control

import (
	"bufio"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/internal/server/acl"
	"github.com/ackwrap/acktier/internal/server/ipam"
	"github.com/ackwrap/acktier/internal/server/relay"
	"github.com/ackwrap/acktier/internal/server/store"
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
type Server struct {
	cfg        Config
	store      *store.FileStore
	ipam       *ipam.Allocator
	relay      *relay.Server
	controller *controllerAuth
	keyless    *keylessJoinAuth
	revision   atomic.Uint64

	managedMu sync.Mutex
	managed   *managedOwnerSigner

	cfUpdateMu sync.Mutex // serialize read/merge/persist/apply of admin updates
	cfMu       sync.RWMutex
	cfOverride *cfEndpointOverride
	cfTunnel   CFTunnelController

	broadcastMu        sync.Mutex
	broadcastSchedMu   sync.Mutex
	broadcastTimer     *time.Timer
	broadcastCoalesce  time.Duration
	subMu              sync.RWMutex
	subscribers        map[uint64]*subscriber
	nodeSubscribers    map[types.NodeID]uint64
	nodeLiveStreams    map[types.NodeID]int
	offlineTimers      map[types.NodeID]*offlineGraceEntry
	offlineGracePeriod time.Duration
	liveStreams        int
	pendingStreams     int
	nextSubID          uint64
	maxMapStreams      int
	maxDrainingStreams int
	maxPendingStreams  int

	hbMu            sync.Mutex
	hbStates        map[types.PublicKey]*nodeHeartbeatState
	hbMinInterval   time.Duration
	hbBurst         float64
	hbPersistWindow time.Duration
	hbPersistCount  atomic.Uint64
	broadcastCount  atomic.Uint64
}

func NewServer(cfg Config, st *store.FileStore) *Server {
	// Signed policy controls IPv6 allocation. Legacy registrations get IPv4 only.
	alloc := ipam.NewAllocator(ipam.DefaultIPv4Prefix, netip.Prefix{})
	for _, sn := range st.ListNodes() {
		alloc.Reserve(sn.Node.IPv4)
	}

	s := &Server{
		cfg:                cfg,
		store:              st,
		ipam:               alloc,
		controller:         newControllerAuth(),
		subscribers:        make(map[uint64]*subscriber),
		nodeSubscribers:    make(map[types.NodeID]uint64),
		nodeLiveStreams:    make(map[types.NodeID]int),
		offlineTimers:      make(map[types.NodeID]*offlineGraceEntry),
		offlineGracePeriod: defaultOfflineGrace,
		hbStates:           make(map[types.PublicKey]*nodeHeartbeatState),
		hbMinInterval:      500 * time.Millisecond,
		hbBurst:            4,
		hbPersistWindow:    30 * time.Second,
		broadcastCoalesce:  50 * time.Millisecond,
	}
	s.revision.Store(1)
	if !cfg.DisableKeylessJoin || !cfg.CenterNodeKey.IsZero() {
		s.keyless = &keylessJoinAuth{challenges: newControllerAuth()}
	}
	s.relay = relay.NewServer(func(key types.PublicKey, token string) bool {
		return !s.ownerSetupPending() && s.authenticateNodeToken(key, token) && s.store.OwnerAllowsRelay(key, time.Now())
	}, cfg.DisableRelayData)
	s.relay.SetAuthExpiry(func(key types.PublicKey, token string, now time.Time) (time.Time, bool) {
		if s.ownerSetupPending() || !s.authenticateNodeToken(key, token) {
			return time.Time{}, false
		}
		return s.store.OwnerRelayExpiry(key, now)
	})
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

func (s *Server) authenticateNodeToken(nodeKey types.PublicKey, token string) bool {
	_, ok := s.store.AuthenticateNode(nodeKey, token)
	return ok
}

// Handler serves the Node Control Plane and `/relay` Upgrade.
// When RequireOwner is true, Web management and `/api/v1/admin/*` are NOT mounted here
// (they return 404 on the node listener and must be served via AdminHandler on a dedicated listener).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Public health check
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "revision": s.revision.Load(), "ownerSetupRequired": s.ownerSetupPending(),
		})
	})

	// Relay connection upgrade endpoint
	mux.HandleFunc("GET /relay", s.afterOwnerSetup(s.handleRelayUpgrade))

	// Node Control Plane endpoints
	mux.HandleFunc("POST /api/v1/node/register", s.afterOwnerSetup(s.handleNodeRegister))
	s.mountKeylessJoin(mux)
	mux.HandleFunc("POST /api/v1/node/heartbeat", s.afterOwnerSetup(s.handleNodeHeartbeat))
	mux.HandleFunc("GET /api/v1/node/map/stream", s.afterOwnerSetup(s.handleNodeMapStream))
	s.mountTrustedNodeAPI(mux)

	if !s.cfg.RequireOwner {
		// Legacy / non-owner test mode Admin API endpoints
		mux.HandleFunc("GET /api/v1/admin/status", s.requireAdmin(s.handleAdminStatus))
		mux.HandleFunc("GET /api/v1/admin/nodes", s.requireAdmin(s.handleAdminListNodes))
		mux.HandleFunc("DELETE /api/v1/admin/nodes/{id}", s.requireAdmin(s.legacyPolicyOnly(s.handleAdminDeleteNode)))
		mux.HandleFunc("POST /api/v1/admin/nodes/{id}/rekey", s.requireAdmin(s.legacyPolicyOnly(s.handleAdminRekeyNode)))
		mux.HandleFunc("POST /api/v1/admin/nodes/{id}/rename", s.requireAdmin(s.legacyPolicyOnly(s.handleAdminRenameNode)))
		mux.HandleFunc("POST /api/v1/admin/nodes/{id}/routes/approve", s.requireAdmin(s.legacyPolicyOnly(s.handleAdminApproveRoutes)))
		mux.HandleFunc("GET /api/v1/admin/keys", s.requireAdmin(s.handleAdminListKeys))
		mux.HandleFunc("POST /api/v1/admin/keys", s.requireAdmin(s.handleAdminCreateKey))
		mux.HandleFunc("DELETE /api/v1/admin/keys/{id}", s.requireAdmin(s.handleAdminRevokeKey))
		mux.HandleFunc("GET /api/v1/admin/acl", s.requireAdmin(s.legacyPolicyOnly(s.handleAdminGetACL)))
		mux.HandleFunc("PUT /api/v1/admin/acl", s.requireAdmin(s.legacyPolicyOnly(s.handleAdminPutACL)))
		mux.HandleFunc("PUT /api/v1/admin/dns", s.requireAdmin(s.legacyPolicyOnly(s.handleAdminPutDNS)))
		mux.HandleFunc("GET /api/v1/admin/owner/requests", s.requireAdmin(s.handleOwnerRequests))
		mux.HandleFunc("DELETE /api/v1/admin/owner/requests/{key}", s.requireAdmin(s.handleRejectOwnerRequest))
		mux.HandleFunc("PUT /api/v1/admin/owner/authorization", s.requireAdmin(s.handleOwnerPublication))
		mux.HandleFunc("GET /api/v1/admin/owner/authorization", s.requireAdmin(s.handleGetOwnerPublication))
	}

	return mux
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.OwnerMode() == "trusted-node" {
			writeError(w, http.StatusForbidden, "trusted node signature required")
			return
		}
		auth := extractBearer(r)
		if !secretEqual(s.cfg.AdminToken, auth) {
			writeError(w, http.StatusUnauthorized, "invalid admin token")
			return
		}
		next(w, r)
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
	if len(in) > maxEndpointsPerNode {
		in = in[:maxEndpointsPerNode]
	}
	out := make([]types.Endpoint, 0, len(in))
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
		out = append(out, types.Endpoint{
			Proto: ep.Proto,
			Addr:  net.JoinHostPort(ip.String(), strconv.Itoa(port)),
			IsLAN: ep.IsLAN && ip.IsPrivate(),
		})
	}
	return out
}

func (s *Server) disconnectNodeSessions(nodeKey types.PublicKey) {
	s.relay.Disconnect(nodeKey)
	s.subMu.Lock()
	s.cancelOfflineTimerByKeyLocked(nodeKey)
	var targets []*subscriber
	for id, sub := range s.subscribers {
		if sub.nodeKey == nodeKey {
			targets = append(targets, s.removeSubscriberLocked(id))
		}
	}
	s.subMu.Unlock()
	for _, sub := range targets {
		sub.close()
	}
}

func (s *Server) handleNodeRegister(w http.ResponseWriter, r *http.Request) {
	var req types.RegisterRequest
	if err := decodeBoundedJSON(w, r, maxControlJSONBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid or oversized json body")
		return
	}
	if req.MachineKey.IsZero() || req.NodeKey.IsZero() {
		writeError(w, http.StatusBadRequest, "machineKey and nodeKey are required")
		return
	}
	if req.NodeKey == s.cfg.CenterNodeKey && r.Context().Value(centerNodeRequest{}) == nil {
		writeError(w, http.StatusForbidden, "the center node may only register through its local listener")
		return
	}
	if !s.checkOwnerNetwork(w, req.OwnerNetworkID) {
		return
	}
	token := extractBearer(r)
	keyless := req.KeylessProof != nil
	if keyless && !s.checkKeylessJoin(w, r, req, token) {
		return
	}
	if len(req.AdvertisedRoutes) > maxRoutesPerNode {
		req.AdvertisedRoutes = req.AdvertisedRoutes[:maxRoutesPerNode]
	}
	req.TransportPorts = sanitizeTransportPorts(req.TransportPorts)
	req.Endpoints = sanitizeEndpoints(req.Endpoints, s.store.Overlay())
	req.Hostname = types.NormalizeHostname(req.Hostname)
	req.OS = types.NormalizeHostname(req.OS)
	if !s.checkRegistrationKey(w, &req) {
		return
	}
	var sn store.StoredNode
	var oldKey types.PublicKey
	var err error
	if keyless {
		sn, oldKey, err = s.store.RegisterKeylessNode(req)
	} else {
		sn, oldKey, err = s.store.RegisterNode(req, token, s.ipam.Allocate, s.ipam.Release)
	}
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNodeAuth), errors.Is(err, store.ErrKeyRequired):
			writeError(w, http.StatusForbidden, err.Error())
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
	if !oldKey.IsZero() {
		s.disconnectNodeSessions(oldKey)
	}
	if req.OwnerNetworkID != "" {
		log.Printf("[control] registered coordination record #%d (%s)", sn.Node.ID, sn.Node.Name)
	} else {
		log.Printf("[control] registered node #%d (%s) -> %s", sn.Node.ID, sn.Node.Name, sn.Node.IPv4)
	}

	if !s.redeemManagedInvitation(sn) && s.isOwnerApproved(sn.Node.NodeKey) {
		s.broadcastTopologyChange()
	}
	nm, ok := s.buildNetMapFor(sn.Node.ID)
	if !ok || nm.Self.NodeKey != req.NodeKey {
		writeError(w, http.StatusForbidden, "node registration no longer current")
		return
	}
	writeJSON(w, http.StatusOK, types.RegisterResponse{
		NodeToken: sn.NodeToken,
		NetMap:    nm,
	})
}

func (s *Server) isOwnerApproved(key types.PublicKey) bool {
	return s.store.OwnerAllowsRelay(key, time.Now())
}

func (s *Server) allowHeartbeat(key types.PublicKey, now time.Time) (allowed bool, shouldPersistLastSeen bool) {
	s.hbMu.Lock()
	defer s.hbMu.Unlock()
	minInt := s.hbMinInterval
	burst := s.hbBurst
	if burst <= 0 {
		burst = 4
	}
	persistWin := s.hbPersistWindow
	if persistWin <= 0 {
		persistWin = 30 * time.Second
	}
	st := s.hbStates[key]
	if st == nil {
		st = &nodeHeartbeatState{tokens: burst, lastRefill: now}
		s.hbStates[key] = st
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

func (s *Server) markHeartbeatPersisted(key types.PublicKey, now time.Time) {
	s.hbMu.Lock()
	if st := s.hbStates[key]; st != nil {
		st.lastPersist = now
	}
	s.hbMu.Unlock()
	s.hbPersistCount.Add(1)
}

func (s *Server) handleNodeHeartbeat(w http.ResponseWriter, r *http.Request) {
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
	if !s.checkOwnerNetwork(w, req.OwnerNetworkID) {
		return
	}
	// Authenticate before consuming rate-limit budget so unauthenticated traffic cannot starve real nodes.
	if !s.authenticateNodeToken(req.NodeKey, bearer) {
		writeError(w, http.StatusUnauthorized, "unauthorized node")
		return
	}
	now := time.Now().UTC()
	allowed, persistLastSeen := s.allowHeartbeat(req.NodeKey, now)
	if !allowed {
		writeError(w, http.StatusTooManyRequests, "heartbeat rate limit exceeded")
		return
	}

	cleanPorts := sanitizeTransportPorts(req.TransportPorts)
	cleanEps := sanitizeEndpoints(req.Endpoints, s.store.Overlay())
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

	var nodeID types.NodeID
	var changed bool
	var persisted bool
	err := s.store.UpdateAuthenticatedNode(req.NodeKey, bearer, func(node *types.PeerNode) bool {
		nodeID = node.ID
		portsChanged := req.TransportPorts != nil && !transportPortsEqual(node.TransportPorts, cleanPorts)
		changed = !node.Online || node.CanRelay != req.CanRelay || node.MeshSourceRoute != req.MeshSourceRoute || portsChanged ||
			node.PreferredRelayID != req.PreferredRelayID ||
			!endpointsEqual(node.Endpoints, cleanEps) || !linksEquivalent(node.Links, links)
		if req.TransportPorts != nil {
			node.TransportPorts = cleanPorts
		}
		node.Endpoints = cleanEps
		if links != nil {
			node.Links = links
		}
		if routes != nil {
			node.AdvertisedRoutes = routes
		}
		node.CanRelay = req.CanRelay
		node.MeshSourceRoute = req.MeshSourceRoute
		node.PreferredRelayID = req.PreferredRelayID
		node.Online = true
		node.LastSeen = now
		persisted = changed || persistLastSeen || node.NAT != natReport || node.ControlViaRelay != ctrlRelay || node.ControlMapPath != mapPath
		node.NAT = natReport
		node.ControlViaRelay = ctrlRelay
		node.ControlMapPath = mapPath
		return persisted
	})
	if err != nil {
		if errors.Is(err, store.ErrNodeAuth) {
			writeError(w, http.StatusUnauthorized, "unauthorized node")
		} else {
			writeError(w, http.StatusInternalServerError, "could not persist heartbeat")
		}
		return
	}
	if persisted {
		s.markHeartbeatPersisted(req.NodeKey, now)
	}
	if nodeID != 0 {
		s.subMu.Lock()
		s.cancelOfflineTimerLocked(nodeID)
		if s.nodeSubscribers[nodeID] == 0 && s.offlineGracePeriod > 0 {
			s.scheduleNodeOfflineLocked(nodeID, req.NodeKey, bearer)
		}
		s.subMu.Unlock()
	}

	// Only approved nodes participate in fleet topology; coalesce rapid heartbeat bursts.
	if changed && s.isOwnerApproved(req.NodeKey) {
		s.scheduleTopologyBroadcast()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "revision": s.revision.Load()})
}

func endpointsEqual(a, b []types.Endpoint) bool {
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

// linksEquivalent treats small quality changes as noise while preserving reachability and protocol changes.
func linksEquivalent(oldLinks, newLinks []types.PeerLink) bool {
	if newLinks == nil {
		return true
	}
	if oldLinks == nil || len(oldLinks) != len(newLinks) {
		return false
	}
	oldMap := make(map[types.PublicKey]types.PeerLink, len(oldLinks))
	for _, l := range oldLinks {
		oldMap[l.Target] = l
	}
	for _, nl := range newLinks {
		previous, ok := oldMap[nl.Target]
		if !ok || previous.Proto != nl.Proto || !slices.Equal(previous.Protos, nl.Protos) {
			return false
		}
		oldCost := previous.EffectiveCostMs()
		newCost := nl.EffectiveCostMs()
		diff := newCost - oldCost
		if diff < 0 {
			diff = -diff
		}
		if oldCost > 0 && diff/oldCost > 0.20 && diff > 2.0 {
			return false
		}
	}
	return true
}

func (s *Server) handleRelayUpgrade(w http.ResponseWriter, r *http.Request) {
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

// --- Admin Handlers ---

func (s *Server) handleAdminStatus(w http.ResponseWriter, r *http.Request) {
	nodes := s.store.ListNodes()
	onlineCount := 0
	for _, n := range nodes {
		if n.Node.Online {
			onlineCount++
		}
	}
	relayClients, relayFrames, relayBytes := s.relay.Stats()
	writeJSON(w, http.StatusOK, map[string]any{
		"totalNodes":           len(nodes),
		"onlineNodes":          onlineCount,
		"revision":             s.revision.Load(),
		"relayConnectedNodes":  relayClients,
		"relayForwardedFrames": relayFrames,
		"relayForwardedBytes":  relayBytes,
	})
}

func (s *Server) handleAdminListNodes(w http.ResponseWriter, r *http.Request) {
	if _, locked := s.store.OwnerTrust(); locked {
		_, verified, records := s.store.OwnerTopology()
		writeJSON(w, http.StatusOK, ownerMembers(verified, records))
		return
	}
	stored := s.store.ListNodes()
	nodes := make([]types.PeerNode, 0, len(stored))
	for _, sn := range stored {
		n := sn.Node
		n.AllowedIPs = buildAllowedIPs(n)
		nodes = append(nodes, n)
	}
	writeJSON(w, http.StatusOK, nodes)
}

func (s *Server) handleAdminDeleteNode(w http.ResponseWriter, r *http.Request) {
	idNum, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	deleted, err := s.store.DeleteNode(types.NodeID(idNum))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Immediately kick active Relay and MapStream connections for the revoked node!
	s.disconnectNodeSessions(deleted.Node.NodeKey)
	s.ipam.Release(deleted.Node.IPv4)
	s.broadcastTopologyChange()
	writeJSON(w, http.StatusOK, map[string]any{"deleted": idNum})
}

// handleAdminRekeyNode provides an administrator-authenticated recovery flow to rotate a node's NodeToken
// (and optionally replace its NodeKey/MachineKey) without allowing ordinary PreAuthKeys to hijack nodes.
func (s *Server) handleAdminRekeyNode(w http.ResponseWriter, r *http.Request) {
	idNum, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	var req struct {
		MachineKey types.PublicKey `json:"machineKey,omitempty"`
		NodeKey    types.PublicKey `json:"nodeKey,omitempty"`
	}
	if r.ContentLength != 0 {
		if err := decodeBoundedJSON(w, r, maxControlJSONBytes, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid json")
			return
		}
	}

	sn, oldKey, err := s.store.RekeyNode(types.NodeID(idNum), req.MachineKey, req.NodeKey)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "node not found")
		case errors.Is(err, store.ErrKeyConflict):
			writeError(w, http.StatusConflict, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "could not persist node rekey")
		}
		return
	}
	s.disconnectNodeSessions(oldKey)
	s.broadcastTopologyChange()
	writeJSON(w, http.StatusOK, map[string]any{
		"nodeId":    sn.Node.ID,
		"nodeToken": sn.NodeToken,
		"node":      sn.Node,
	})
}

func (s *Server) handleAdminRenameNode(w http.ResponseWriter, r *http.Request) {
	idNum, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := decodeBoundedJSON(w, r, maxControlJSONBytes, &req); err != nil || strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "valid name is required")
		return
	}
	sn, err := s.store.RenameNode(types.NodeID(idNum), req.Name)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		if errors.Is(err, store.ErrNameConflict) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.broadcastTopologyChange()
	writeJSON(w, http.StatusOK, sn.Node)
}

func (s *Server) handleAdminApproveRoutes(w http.ResponseWriter, r *http.Request) {
	idNum, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	var req struct {
		Routes []netip.Prefix `json:"routes"`
	}
	if err := decodeBoundedJSON(w, r, maxControlJSONBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if len(req.Routes) > maxRoutesPerNode {
		writeError(w, http.StatusBadRequest, "too many routes")
		return
	}
	normalized := make([]netip.Prefix, 0, len(req.Routes))
	for _, rt := range req.Routes {
		if !rt.IsValid() {
			writeError(w, http.StatusBadRequest, "invalid route prefix")
			return
		}
		if types.OverlapsOverlayOrSpecial(rt) {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("route %s is mapped or overlaps protected address space", rt))
			return
		}
		normalized = append(normalized, rt.Masked())
	}

	sn, err := s.store.SetApprovedRoutes(types.NodeID(idNum), normalized)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
		} else {
			writeError(w, http.StatusInternalServerError, "could not persist route approvals")
		}
		return
	}
	sn.Node.AllowedIPs = buildAllowedIPs(sn.Node)
	s.broadcastTopologyChange()
	writeJSON(w, http.StatusOK, sn.Node)
}

func (s *Server) handleAdminListKeys(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.store.ListPreAuthKeys())
}

func (s *Server) handleAdminCreateKey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Label      string   `json:"label"`
		Reusable   bool     `json:"reusable"`
		Ephemeral  bool     `json:"ephemeral"`
		Tags       []string `json:"tags"`
		TTLSeconds int64    `json:"ttlSeconds"`
		Direct     bool     `json:"direct"`
	}
	if r.ContentLength != 0 {
		if err := decodeBoundedJSON(w, r, maxControlJSONBytes, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid json")
			return
		}
	}
	if req.Direct {
		writeError(w, http.StatusForbidden, "one-time invitations require a managed signing administrator")
		return
	}
	ttl := 24 * time.Hour
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	pak, err := s.CreateEnrollmentKey(req.Label, req.Reusable, req.Ephemeral, req.Tags, ttl)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, pak)
}

func (s *Server) handleAdminRevokeKey(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.RevokePreAuthKey(id); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": id})
}

func (s *Server) handleAdminGetACL(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.store.GetACLPolicy())
}

func (s *Server) handleAdminPutACL(w http.ResponseWriter, r *http.Request) {
	var pol types.ACLPolicy
	if err := decodeBoundedJSON(w, r, maxACLJSONBytes, &pol); err != nil {
		writeError(w, http.StatusBadRequest, "invalid or oversized acl policy json")
		return
	}
	if err := acl.Validate(pol); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(pol.ACLs) > 0 {
		records := s.store.ListNodes()
		peers := make([]types.PeerNode, 0, len(records))
		for _, record := range records {
			if !record.Node.KeyRevoked {
				peers = append(peers, record.Node)
			}
		}
		if _, err := acl.Compile(pol, peers); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if err := s.store.SetACLPolicy(pol); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.broadcastTopologyChange()
	writeJSON(w, http.StatusOK, pol)
}

func (s *Server) handleAdminPutDNS(w http.ResponseWriter, r *http.Request) {
	var cfg types.DNSConfig
	if err := decodeBoundedJSON(w, r, maxControlJSONBytes, &cfg); err != nil {
		writeError(w, http.StatusBadRequest, "invalid dns config json")
		return
	}
	if cfg.MagicDNSSuffix == "" {
		cfg.MagicDNSSuffix = "ack.internal"
	}
	if err := s.store.SetDNSConfig(cfg); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.broadcastTopologyChange()
	writeJSON(w, http.StatusOK, cfg)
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
