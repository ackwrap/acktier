package cftunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"
)

const serviceQuickReadyTimeout = 30 * time.Second

// Settings describes the desired Cloudflare Tunnel runtime configuration.
// Kept independent of internal/server/store to avoid import cycles.
type Settings struct {
	Mode         string    `json:"mode"`
	Token        string    `json:"token,omitempty"`
	PublicHost   string    `json:"publicHost,omitempty"`
	AutoDownload bool      `json:"autoDownload"`
	UpdatedAt    time.Time `json:"updatedAt,omitzero"`
}

// Status reports the live Cloudflare Tunnel state for admin APIs and startup
// reporting. It never includes the raw tunnel token.
type Status struct {
	Mode            string    `json:"mode"`
	Running         bool      `json:"running"`
	PublicURL       string    `json:"publicUrl"`
	PublicHost      string    `json:"publicHost"`
	TokenConfigured bool      `json:"tokenConfigured"`
	AutoDownload    bool      `json:"autoDownload"`
	CLIControlled   bool      `json:"cliControlled"`
	LastError       string    `json:"lastError,omitempty"`
	UpdatedAt       time.Time `json:"updatedAt,omitzero"`
}

// ServiceConfig configures a hot-reconfigurable Cloudflare Tunnel Service.
type ServiceConfig struct {
	Binary           string // Trusted local operator setting; never supplied by the admin API.
	TargetURL        string
	DownloadDir      string
	CLIControlled    bool
	Logger           func(string, ...any)
	NewManager       func(Config) (*Manager, error)
	OnEndpointChange func(active bool, publicHost, relayAddr string, useTLS bool)
}

// Service manages a hot-reconfigurable cloudflared Manager lifecycle.
// Subprocesses are bound to Service's internal context rather than the caller's
// Apply context so HTTP requests returning never terminate a running tunnel.
type Service struct {
	sc         ServiceConfig
	newManager func(Config) (*Manager, error)

	runCtx    context.Context
	runCancel context.CancelFunc

	applyMu sync.Mutex
	closed  bool

	stateMu    sync.RWMutex
	cfg        Settings
	mgr        *Manager
	publicURL  string
	publicHost string
	lastError  string
}

// NewService constructs a stopped Cloudflare Tunnel Service.
func NewService(sc ServiceConfig) *Service {
	newMgr := sc.NewManager
	if newMgr == nil {
		newMgr = New
	}
	runCtx, runCancel := context.WithCancel(context.Background())
	return &Service{
		sc:         sc,
		newManager: newMgr,
		runCtx:     runCtx,
		runCancel:  runCancel,
		cfg: Settings{
			Mode:         "off",
			AutoDownload: true,
		},
	}
}

// NormalizePublicHost trims a user-supplied hostname or URL into a bare host
// suitable for https://<host> and <host>:443 endpoint advertisements.
func NormalizePublicHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	candidate := s
	if !strings.Contains(candidate, "://") {
		candidate = "https://" + candidate
	}
	u, err := url.Parse(candidate)
	if err != nil {
		return ""
	}
	host := strings.TrimSpace(u.Hostname())
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return ""
	}
	for _, r := range host {
		if r <= 0x20 || r == 0x7f {
			return ""
		}
	}
	return strings.ToLower(host)
}

// ValidNamedHost requires a DNS hostname suitable for the public HTTPS entry.
func ValidNamedHost(host string) bool {
	if len(host) > 253 || !strings.Contains(host, ".") || strings.HasSuffix(host, ".localhost") || net.ParseIP(host) != nil {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// RedactToken replaces any occurrence of token in msg with "[REDACTED]".
func RedactToken(msg, token string) string {
	if token == "" || msg == "" {
		return msg
	}
	return strings.ReplaceAll(msg, token, "[REDACTED]")
}

// Apply transitions the tunnel service to cfg, stopping any previous Manager
// first. Caller ctx bounds only the startup/discovery phase; once started, the
// tunnel runs under Service's lifetime until replaced or Close is called.
func (s *Service) Apply(ctx context.Context, cfg Settings) (Status, error) {
	cfg.Mode = strings.ToLower(strings.TrimSpace(cfg.Mode))
	if cfg.Mode == "" {
		cfg.Mode = "off"
	}
	switch cfg.Mode {
	case "off", "quick", "named":
	default:
		return s.Status(), fmt.Errorf("cftunnel: invalid mode %q", cfg.Mode)
	}
	cfg.Token = strings.TrimSpace(cfg.Token)
	cfg.PublicHost = NormalizePublicHost(cfg.PublicHost)
	if cfg.Mode == "named" && (!ValidNamedHost(cfg.PublicHost) || cfg.Token == "") {
		return s.Status(), errors.New("cftunnel: named mode requires a token and a public DNS hostname (-public-host)")
	}

	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	if s.closed || s.runCtx.Err() != nil {
		return s.Status(), errors.New("cftunnel: service is closed")
	}

	s.stopCurrentManagerLocked()

	if cfg.Mode == "off" {
		s.stateMu.Lock()
		s.cfg = cfg
		s.publicURL = ""
		s.publicHost = ""
		s.lastError = ""
		s.stateMu.Unlock()
		s.notifyEndpoint(false, "", "", false)
		return s.Status(), nil
	}

	mgrCfg := Config{
		Binary:       s.sc.Binary,
		DownloadDir:  s.sc.DownloadDir,
		AutoDownload: cfg.AutoDownload,
		TargetURL:    s.sc.TargetURL,
		ReadyTimeout: serviceQuickReadyTimeout,
		Logger:       s.sc.Logger,
	}
	if cfg.Mode == "quick" {
		mgrCfg.QuickTunnel = true
	} else {
		mgrCfg.Token = cfg.Token
	}

	mgr, err := s.newManager(mgrCfg)
	if err != nil {
		safeErr := errors.New(RedactToken(err.Error(), cfg.Token))
		s.recordFailure(cfg, safeErr)
		s.notifyEndpoint(false, "", "", false)
		return s.Status(), safeErr
	}

	discoveredURL, startErr := s.startManager(ctx, mgr)
	if startErr != nil {
		_ = mgr.Close()
		safeErr := errors.New(RedactToken(startErr.Error(), cfg.Token))
		s.recordFailure(cfg, safeErr)
		s.notifyEndpoint(false, "", "", false)
		return s.Status(), safeErr
	}

	var publicHost, publicURL string
	if cfg.Mode == "quick" {
		publicURL = strings.TrimSpace(discoveredURL)
		if u, parseErr := url.Parse(publicURL); parseErr == nil {
			publicHost = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
		}
	} else {
		publicHost = cfg.PublicHost
		if publicHost != "" {
			publicURL = "https://" + publicHost
		}
	}

	s.stateMu.Lock()
	s.mgr = mgr
	s.cfg = cfg
	s.publicURL = publicURL
	s.publicHost = publicHost
	s.lastError = ""
	s.stateMu.Unlock()

	if publicHost != "" {
		s.notifyEndpoint(true, publicHost, net.JoinHostPort(publicHost, "443"), true)
	} else {
		s.notifyEndpoint(false, "", "", false)
	}
	if cfg.Mode == "quick" {
		go s.watchQuickExit(mgr, cfg)
	}
	return s.Status(), nil
}

func (s *Service) watchQuickExit(mgr *Manager, cfg Settings) {
	<-mgr.quickDone
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if s.runCtx.Err() != nil {
		return // Close cancels the process before waiting for an in-progress Apply.
	}
	s.stateMu.RLock()
	current := s.mgr == mgr
	s.stateMu.RUnlock()
	if current {
		s.recordFailure(cfg, errors.New("cftunnel: quick tunnel exited; reapply settings to obtain a new URL"))
		s.notifyEndpoint(false, "", "", false)
	}
}

func (s *Service) startManager(ctx context.Context, mgr *Manager) (string, error) {
	type startResult struct {
		url string
		err error
	}
	done := make(chan startResult, 1)
	go func() {
		u, err := mgr.Start(s.runCtx)
		done <- startResult{url: u, err: err}
	}()

	var res startResult
	if ctx != nil && ctx.Done() != nil {
		select {
		case res = <-done:
		case <-ctx.Done():
			_ = mgr.Close()
			res = <-done
			if res.err == nil {
				res.err = ctx.Err()
			}
		}
	} else {
		res = <-done
	}
	if res.err != nil {
		return "", res.err
	}
	if s.runCtx.Err() != nil {
		return "", s.runCtx.Err()
	}
	return res.url, nil
}

func (s *Service) stopCurrentManagerLocked() {
	s.stateMu.Lock()
	prev := s.mgr
	s.mgr = nil
	s.stateMu.Unlock()
	if prev != nil {
		_ = prev.Close()
	}
}

func (s *Service) recordFailure(cfg Settings, err error) {
	s.stateMu.Lock()
	s.mgr = nil
	s.cfg = cfg
	s.publicURL = ""
	s.publicHost = ""
	if err != nil {
		s.lastError = err.Error()
	}
	s.stateMu.Unlock()
}

func (s *Service) notifyEndpoint(active bool, publicHost, relayAddr string, useTLS bool) {
	if s.sc.OnEndpointChange != nil {
		s.sc.OnEndpointChange(active, publicHost, relayAddr, useTLS)
	}
}

// Status returns a snapshot of the service's current runtime status.
func (s *Service) Status() Status {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()

	mode := s.cfg.Mode
	if mode == "" {
		mode = "off"
	}
	running := s.mgr != nil && s.mgr.Running()
	return Status{
		Mode:            mode,
		Running:         running,
		PublicURL:       s.publicURL,
		PublicHost:      s.publicHost,
		TokenConfigured: s.cfg.Token != "",
		AutoDownload:    s.cfg.AutoDownload,
		CLIControlled:   s.sc.CLIControlled,
		LastError:       s.lastError,
		UpdatedAt:       s.cfg.UpdatedAt,
	}
}

// Close stops any active tunnel subprocess and prevents future Apply calls.
func (s *Service) Close() error {
	s.runCancel()
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	s.closed = true
	s.stateMu.Lock()
	mgr := s.mgr
	s.mgr = nil
	s.stateMu.Unlock()
	if mgr != nil {
		return mgr.Close()
	}
	return nil
}
