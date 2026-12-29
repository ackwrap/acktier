package localapi

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/engine"
	"github.com/ackwrap/acktier/internal/secfile"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	DefaultAddr     = "127.0.0.1:41920"
	maxLocalAPIBody = 64 * 1024
)

func generateFallbackToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return "lapi_" + hex.EncodeToString(b)
}

// TokenFilePathForAddr computes the deterministic owner-only LocalAPI token file path for a given listen addr or URL.
func TokenFilePathForAddr(addrOrURL string) string {
	raw := strings.TrimSpace(addrOrURL)
	if raw == "" {
		raw = DefaultAddr
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			raw = u.Host
		}
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		port = "41920"
		host = "127.0.0.1"
	}
	if host == "" || strings.EqualFold(host, "localhost") {
		host = "127.0.0.1"
	}
	safeHost := strings.NewReplacer(":", "_", ".", "_", "[", "", "]", "").Replace(host)
	baseDir, err := os.UserConfigDir()
	if err != nil || baseDir == "" {
		baseDir = os.TempDir()
	}
	return filepath.Join(baseDir, "acktier", fmt.Sprintf("localapi-%s-%s.token", safeHost, port))
}

// WriteTokenFile persists the LocalAPI bearer token with strict owner-only OS permissions (0600 / Protected Windows DACL).
func WriteTokenFile(listenAddr, token string) (string, error) {
	p := TokenFilePathForAddr(listenAddr)
	if err := secfile.WritePrivate(p, []byte(strings.TrimSpace(token)+"\n")); err != nil {
		return "", err
	}
	return p, nil
}

// ReadTokenFile loads the LocalAPI bearer token for targetAddrOrURL if accessible to the current OS user.
func ReadTokenFile(targetAddrOrURL string) string {
	if envTok := strings.TrimSpace(os.Getenv("ACKTIER_LOCAL_TOKEN")); envTok != "" {
		return envTok
	}
	p := TokenFilePathForAddr(targetAddrOrURL)
	raw, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

// WatchEvent is a single NDJSON push frame streamed from GET /local/v1/watch.
type WatchEvent struct {
	Type   string                   `json:"type"`
	Time   time.Time                `json:"time"`
	Status *engine.StatusResponse   `json:"status,omitempty"`
	Mesh   *engine.MeshStatusReport `json:"mesh,omitempty"`
	Logs   []LogEntry               `json:"logs,omitempty"`
	Log    *LogEntry                `json:"log,omitempty"`
}

// Server exposes authenticated local daemon management endpoints to the `acktierd` CLI and desktop GUI.
type Server struct {
	eng        *engine.Engine
	token      string
	logs       *LogBuffer
	watchMu    sync.Mutex
	nextWatch  uint64
	watchChans map[uint64]chan struct{}
}

func NewServer(eng *engine.Engine, authToken string) *Server {
	tok := strings.TrimSpace(authToken)
	if tok == "" {
		tok = eng.LocalAPIToken()
	}
	if tok == "" {
		tok = generateFallbackToken()
	}
	return &Server{
		eng:        eng,
		token:      tok,
		logs:       NewLogBuffer(defaultLogCapacity),
		watchChans: make(map[uint64]chan struct{}),
	}
}

func (s *Server) Token() string {
	return s.token
}

// LogBuffer returns the ring-buffer log hub streamed by /local/v1/logs and /local/v1/watch.
func (s *Server) LogBuffer() *LogBuffer {
	return s.logs
}

// NotifyWatchers wakes all connected /local/v1/watch streams so state transitions push immediately.
func (s *Server) NotifyWatchers() {
	s.watchMu.Lock()
	chans := make([]chan struct{}, 0, len(s.watchChans))
	for _, ch := range s.watchChans {
		chans = append(chans, ch)
	}
	s.watchMu.Unlock()

	for _, ch := range chans {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (s *Server) subscribeStateWake() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	s.watchMu.Lock()
	s.nextWatch++
	id := s.nextWatch
	s.watchChans[id] = ch
	s.watchMu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			s.watchMu.Lock()
			delete(s.watchChans, id)
			s.watchMu.Unlock()
		})
	}
	return ch, unsub
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /local/v1/status", s.requireLocalAuth(s.handleStatus))
	mux.HandleFunc("GET /local/v1/mesh", s.requireLocalAuth(s.handleMesh))
	mux.HandleFunc("GET /local/v1/netcheck", s.requireLocalAuth(s.handleNetCheck))
	mux.HandleFunc("GET /local/v1/dns", s.requireLocalAuth(s.handleDNSLookup))
	mux.HandleFunc("GET /local/v1/logs", s.requireLocalAuth(s.handleLogs))
	mux.HandleFunc("GET /local/v1/watch", s.requireLocalAuth(s.handleWatch))
	mux.HandleFunc("POST /local/v1/exit-node", s.requireLocalAuth(s.handleSetExitNode))
	mux.HandleFunc("PATCH /local/v1/exit-node", s.requireLocalAuth(s.handleExitProtection))
	mux.HandleFunc("GET /local/v1/exit-upstream", s.requireLocalAuth(s.handleGetExitUpstream))
	mux.HandleFunc("GET /local/v1/exit-publication", s.requireLocalAuth(s.handleExitPublication))
	mux.HandleFunc("PUT /local/v1/exit-publication", s.requireLocalAuth(s.handleExitPublication))
	mux.HandleFunc("POST /local/v1/exit-choices", s.requireLocalAuth(s.handleExitChoices))
	mux.HandleFunc("PUT /local/v1/exit-upstream", s.requireLocalAuth(s.handleSetExitUpstream))
	mux.HandleFunc("POST /local/v1/exit-upstream/rotate", s.requireLocalAuth(s.handleRotateExitUpstream))
	mux.HandleFunc("POST /local/v1/transport", s.requireLocalAuth(s.handleSetPeerTransport))
	mux.HandleFunc("POST /local/v1/peer-relay", s.requireLocalAuth(s.handleSetPeerRelay))
	mux.HandleFunc("POST /local/v1/hostname", s.requireLocalAuth(s.handleSetHostname))
	mux.HandleFunc("PUT /local/v1/runtime-config", s.requireLocalAuth(s.handleRuntimeConfig))
	mux.HandleFunc("GET /local/v1/transport-listeners", s.requireLocalAuth(s.handleTransportListeners))
	mux.HandleFunc("PUT /local/v1/transport-listeners", s.requireLocalAuth(s.handleTransportListeners))
	mux.HandleFunc("POST /local/v1/network-change", s.requireLocalAuth(s.handleNetworkChange))
	mux.HandleFunc("POST /local/v1/up", s.requireLocalAuth(s.handleUp))
	mux.HandleFunc("POST /local/v1/down", s.requireLocalAuth(s.handleDown))
	mux.HandleFunc("PUT /local/v1/icmp-simulation", s.requireLocalAuth(s.handleICMPSimulation))
	mux.HandleFunc("POST /local/v1/ping", s.requireLocalAuth(s.handlePing))
	mux.HandleFunc("GET /local/v1/p2p/status", s.requireLocalAuth(s.handleP2PStatus))
	mux.HandleFunc("POST /local/v1/p2p/init", s.requireLocalAuth(s.handleP2PInit))
	mux.HandleFunc("POST /local/v1/p2p/invite", s.requireLocalAuth(s.handleP2PInvite))
	mux.HandleFunc("POST /local/v1/p2p/join", s.requireLocalAuth(s.handleP2PJoin))
	mux.HandleFunc("POST /local/v1/p2p/approve", s.requireLocalAuth(s.handleP2PApprove))
	mux.HandleFunc("POST /local/v1/p2p/revoke", s.requireLocalAuth(s.handleP2PRevoke))
	mux.HandleFunc("POST /local/v1/p2p/recovery/export", s.requireLocalAuth(s.handleP2PRecoveryExport))
	mux.HandleFunc("POST /local/v1/p2p/recovery/import", s.requireLocalAuth(s.handleP2PRecoveryImport))
	return mux
}

// IsAuthorizedRequest reports whether r passes LocalAPI browser-isolation and either
// OS-kernel IPC authentication or loopback bearer token verification.
func IsAuthorizedRequest(r *http.Request, token string) bool {
	if r.Header.Get("Origin") != "" {
		return false
	}
	if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && !strings.EqualFold(sfs, "none") {
		return false
	}
	if IsIPCTrustedRequest(r) {
		return true
	}
	provided := strings.TrimSpace(r.Header.Get("X-AckTier-Local-Token"))
	if provided == "" {
		hdr := r.Header.Get("Authorization")
		if len(hdr) >= 7 && strings.EqualFold(hdr[:7], "Bearer ") {
			provided = strings.TrimSpace(hdr[7:])
		}
	}
	return provided != "" && len(provided) == len(token) && subtle.ConstantTimeCompare([]byte(provided), []byte(token)) == 1
}

func (s *Server) requireLocalAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Block browser cross-origin / CSRF / DNS-rebinding requests unconditionally.
		if r.Header.Get("Origin") != "" {
			writeError(w, http.StatusForbidden, "cross-origin browser requests are forbidden on LocalAPI")
			return
		}
		if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && !strings.EqualFold(sfs, "none") {
			writeError(w, http.StatusForbidden, "browser fetch requests are forbidden on LocalAPI")
			return
		}
		if !IsAuthorizedRequest(r, s.token) {
			writeError(w, http.StatusUnauthorized, "missing or invalid LocalAPI bearer token")
			return
		}
		next(w, r)
	}
}

func decodeLocalJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxLocalAPIBody)
	return json.NewDecoder(r.Body).Decode(dst)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.eng.Status())
}

func (s *Server) handleMesh(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.eng.MeshStatus())
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"logs": s.logs.Snapshot(),
	})
}

func snapshotFingerprint(st engine.StatusResponse, mesh engine.MeshStatusReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%t|%d|%d|", st.ICMPSimulation.Enabled, st.ICMPSimulation.MinMS, st.ICMPSimulation.MaxMS)
	fmt.Fprintf(&b, "%s|%t|%s|%s|%s|%d|",
		st.State, st.NetworkAuthorized, st.IPv4, st.IPv6, st.SelfName, st.Revision)
	fmt.Fprintf(&b, "%s|%t|%t|%.1f|",
		st.ServerURL, st.RelayConnected, st.CenterRelaySignalingOnly, st.CenterRelayRTTMs)
	fmt.Fprintf(&b, "%s|%s|%s|%s|%s|%s|",
		st.NAT.Type, st.NAT.Mapping, st.NAT.Filtering, st.NAT.PublicUDPAddr, st.NAT.UPnPMappedUDP, st.NAT.UPnPMappedTCP)
	fmt.Fprintf(&b, "%s|%s|%t|%s|%t|%s|%s|%d|%s|%s|%d|%d|",
		st.ExitNode, st.ExitNodeState, st.ExitSystemRoutes, st.ExitNodeWarning, st.SelfIsExitNode,
		st.ExitConflictCleared, st.ExitConflictPending, len(st.ExitBypass),
		strings.Join(st.ExitBypassDomains, ","), strings.Join(st.ExitBypassDNS, ","), len(st.Peers), len(mesh.Routes))
	for _, protocol := range types.PeerTransports() {
		fmt.Fprintf(&b, "%q:%q|", st.ActiveProtocols[protocol], st.TransportListenErrors[protocol])
	}
	for _, p := range st.Peers {
		fmt.Fprintf(&b, "%d:%t:%s:%s:%.1f:%d:%d;",
			p.ID, p.Online, p.ActivePath, p.UDPPunch, p.RTTMillis, p.RxBytes, p.TxBytes)
	}
	fmt.Fprintf(&b, "|%d:%d|%s", mesh.PeerRelayedFrames, mesh.PeerRelayedBytes, st.NetworkMode)
	if st.Decentralized != nil {
		fmt.Fprintf(&b, "|%t:%t:%d:%t:%d",
			st.Decentralized.Enabled, st.Decentralized.IsAdmin, st.Decentralized.PolicyVersion,
			st.Decentralized.PendingApproval, len(st.Decentralized.PendingJoins))
	}
	if st.ExitUpstream != nil {
		fmt.Fprintf(&b, "|eu:%t:%s:%s:%d:%s:%s:%s:%s:%s:%s:%s",
			st.ExitUpstream.Enabled, st.ExitUpstream.Mode, st.ExitUpstream.Sub2ProxyURL,
			st.ExitUpstream.PoolSize, st.ExitUpstream.ActiveProxy, st.ExitUpstream.ActiveNodeName,
			st.ExitUpstream.ActiveExitIP, st.ExitUpstream.ActiveCountry, st.ExitUpstream.LastError,
			strings.Join(st.ExitUpstream.Proxies, ","), strings.Join(st.ExitUpstream.DNSServers, ","))
	}
	return b.String()
}

func (s *Server) handleWatch(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported by response writer")
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)

	enc := json.NewEncoder(w)
	sendEvent := func(ev WatchEvent) error {
		_ = rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if err := enc.Encode(ev); err != nil {
			return err
		}
		flusher.Flush()
		return nil
	}

	logCh, unsubLogs := s.logs.Subscribe()
	defer unsubLogs()
	wakeCh, unsubWake := s.subscribeStateWake()
	defer unsubWake()

	st := s.eng.Status()
	mesh := s.eng.MeshStatus()
	lastFP := snapshotFingerprint(st, mesh)
	if err := sendEvent(WatchEvent{
		Type:   "snapshot",
		Time:   time.Now().UTC(),
		Status: &st,
		Mesh:   &mesh,
		Logs:   s.logs.Snapshot(),
	}); err != nil {
		return
	}

	deltaTicker := time.NewTicker(1500 * time.Millisecond)
	defer deltaTicker.Stop()
	keepaliveTicker := time.NewTicker(10 * time.Second)
	defer keepaliveTicker.Stop()

	pushSnapshot := func(force bool) error {
		curSt := s.eng.Status()
		curMesh := s.eng.MeshStatus()
		fp := snapshotFingerprint(curSt, curMesh)
		if !force && fp == lastFP {
			return nil
		}
		lastFP = fp
		return sendEvent(WatchEvent{
			Type:   "snapshot",
			Time:   time.Now().UTC(),
			Status: &curSt,
			Mesh:   &curMesh,
		})
	}

	for {
		select {
		case <-r.Context().Done():
			return
		case entry, open := <-logCh:
			if !open {
				return
			}
			evEntry := entry
			if err := sendEvent(WatchEvent{
				Type: "log",
				Time: evEntry.Time,
				Log:  &evEntry,
			}); err != nil {
				return
			}
		case <-wakeCh:
			if err := pushSnapshot(true); err != nil {
				return
			}
		case <-deltaTicker.C:
			if err := pushSnapshot(false); err != nil {
				return
			}
		case now := <-keepaliveTicker.C:
			if err := sendEvent(WatchEvent{
				Type: "keepalive",
				Time: now.UTC(),
			}); err != nil {
				return
			}
		}
	}
}

func (s *Server) handleDNSLookup(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	v4, v6, fqdn, ok := s.eng.LookupDNS(name)
	if !ok {
		writeError(w, http.StatusNotFound, "host not found in MagicDNS")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"fqdn": fqdn,
		"ipv4": v4,
		"ipv6": v6,
	})
}

func (s *Server) handleSetExitNode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ExitNode          *string  `json:"exitNode"`
		AllowLAN          *bool    `json:"allowLanAccess"`
		BlockDirectBypass *bool    `json:"blockDirectBypass"`
		ExitNoFallback    *bool    `json:"exitNoFallback"`
		Bypass            []string `json:"exitBypass"`
		BypassDomains     []string `json:"exitBypassDomains"`
		BypassDNS         []string `json:"exitBypassDns"`
	}
	if err := decodeLocalJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	var target string
	if req.ExitNode != nil {
		target = *req.ExitNode
	}
	if err := s.eng.ApplyExitNodeOptions(engine.ExitNodeOptions{
		Target:            target,
		KeepTarget:        req.ExitNode == nil,
		AllowLAN:          req.AllowLAN,
		BlockDirectBypass: req.BlockDirectBypass,
		ExitNoFallback:    req.ExitNoFallback,
		Bypass:            req.Bypass,
		BypassDomains:     req.BypassDomains,
		BypassDNS:         req.BypassDNS,
	}); err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, engine.ErrSelfExitNodeConflict) {
			code = http.StatusConflict
		}
		writeError(w, code, err.Error())
		return
	}
	appliedExit := s.eng.Status().ExitNode
	if req.ExitNode != nil {
		appliedExit = *req.ExitNode
	}
	s.logs.Add("INFO", "exit-node", fmt.Sprintf("exit node updated to %q", appliedExit))
	s.NotifyWatchers()
	writeJSON(w, http.StatusOK, map[string]string{"exitNode": appliedExit})
}

func (s *Server) handleSetPeerTransport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Peer          string               `json:"peer"`
		PeerTransport types.TransportProto `json:"peerTransport"`
	}
	if err := decodeLocalJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if err := s.eng.SetPeerTransport(req.Peer, req.PeerTransport); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.NotifyWatchers()
	writeJSON(w, http.StatusOK, req)
}

func (s *Server) handleNetworkChange(w http.ResponseWriter, r *http.Request) {
	s.eng.NotifyNetworkChange()
	s.logs.Add("INFO", "underlay", "manual network change roaming probe triggered")
	s.NotifyWatchers()
	writeJSON(w, http.StatusOK, map[string]bool{"roamingTriggered": true})
}

func (s *Server) handleNetCheck(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	writeJSON(w, http.StatusOK, s.eng.NetCheck(ctx))
}

func (s *Server) handleSetHostname(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Hostname string `json:"hostname"`
	}
	if err := decodeLocalJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	hostname := types.NormalizeHostname(req.Hostname)
	if err := s.eng.SetHostname(ctx, hostname); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.logs.Add("INFO", "control", fmt.Sprintf("updated device display name to %q", hostname))
	s.NotifyWatchers()
	writeJSON(w, http.StatusOK, map[string]any{"hostname": hostname})
}

func (s *Server) handleUp(w http.ResponseWriter, r *http.Request) {
	var req engine.UpRequest
	if err := decodeLocalJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.OwnerTrustFile == "" && req.EnrollmentTrust == "" {
		req.TrustOnFirstUse = true
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	nm, err := s.eng.Up(ctx, req)
	if err != nil {
		if errors.Is(err, engine.ErrAwaitingOwner) {
			s.logs.Add("INFO", "control", "join request submitted; waiting for administrator approval")
		} else {
			s.logs.Add("ERROR", "control", fmt.Sprintf("up failed: %v", err))
		}
		s.NotifyWatchers()
		code := http.StatusBadGateway
		if errors.Is(err, engine.ErrSelfExitNodeConflict) {
			code = http.StatusConflict
		}
		writeError(w, code, err.Error())
		return
	}
	s.logs.Add("INFO", "control", fmt.Sprintf("connected to mesh as %s (%s)", nm.Self.Name, nm.Self.IPv4))
	s.NotifyWatchers()
	writeJSON(w, http.StatusOK, nm)
}

func (s *Server) handleDown(w http.ResponseWriter, r *http.Request) {
	if err := s.eng.Down(); err != nil {
		s.logs.Add("ERROR", "control", fmt.Sprintf("down failed: %v", err))
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.logs.Add("INFO", "control", "disconnected overlay session")
	s.NotifyWatchers()
	writeJSON(w, http.StatusOK, map[string]any{"state": "Stopped"})
}

func (s *Server) handlePing(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Target    string `json:"target"`
		TimeoutMs int    `json:"timeoutMs"`
	}
	if err := decodeLocalJSON(w, r, &req); err != nil || req.Target == "" {
		writeError(w, http.StatusBadRequest, "target is required")
		return
	}
	timeout := 3 * time.Second
	if req.TimeoutMs > 0 {
		timeout = time.Duration(req.TimeoutMs) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	res, err := s.eng.PingPeer(ctx, req.Target)
	if err != nil {
		writeError(w, http.StatusGatewayTimeout, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
