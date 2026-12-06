package control

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strings"

	"github.com/ackwrap/acktier/internal/server/cftunnel"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/types"
)

// CFTunnelController abstracts the live Cloudflare Tunnel runtime service so
// control.Server can query status and hot-apply changes from the Web console.
type CFTunnelController interface {
	Status() cftunnel.Status
	Apply(ctx context.Context, cfg cftunnel.Settings) (cftunnel.Status, error)
}

type cfEndpointOverride struct {
	PublicHost string
	RelayAddr  string
	UseTLS     bool
}

type effectiveEndpointConfig struct {
	PublicHost  string
	RelayAddr   string
	STUNAddr    string
	STUNAltAddr string
	UseTLS      bool
}

// SetCFTunnelController attaches a hot-reconfigurable Cloudflare Tunnel service.
func (s *Server) SetCFTunnelController(ctrl CFTunnelController) {
	s.cfMu.Lock()
	s.cfTunnel = ctrl
	s.cfMu.Unlock()
}

func (s *Server) getCFTunnelController() CFTunnelController {
	s.cfMu.RLock()
	ctrl := s.cfTunnel
	s.cfMu.RUnlock()
	return ctrl
}

// SetCFTunnelEndpoint dynamically overrides or clears the advertised relay and
// STUN endpoints whenever Cloudflare Tunnel starts or stops, and broadcasts a
// topology update across all active tenants if the advertised endpoints changed.
func (s *Server) SetCFTunnelEndpoint(active bool, publicHost, relayAddr string, useTLS bool) {
	publicHost = strings.TrimSpace(publicHost)
	relayAddr = strings.TrimSpace(relayAddr)

	var next *cfEndpointOverride
	if active && publicHost != "" && relayAddr != "" {
		next = &cfEndpointOverride{
			PublicHost: publicHost,
			RelayAddr:  relayAddr,
			UseTLS:     useTLS,
		}
	}

	s.cfMu.Lock()
	prev := s.cfOverride
	changed := (prev == nil) != (next == nil) || (prev != nil && next != nil && *prev != *next)
	s.cfOverride = next
	s.cfMu.Unlock()

	if changed {
		for _, rt := range s.allActiveRuntimes() {
			rt.broadcastTopologyChange()
		}
	}
}

func (s *Server) effectiveEndpoints() effectiveEndpointConfig {
	out := effectiveEndpointConfig{
		PublicHost:  s.cfg.PublicHost,
		RelayAddr:   s.cfg.RelayAddr,
		STUNAddr:    s.cfg.STUNAddr,
		STUNAltAddr: s.cfg.STUNAltAddr,
		UseTLS:      s.cfg.UseTLS,
	}
	s.cfMu.RLock()
	ov := s.cfOverride
	s.cfMu.RUnlock()
	if ov != nil {
		out.PublicHost = ov.PublicHost
		out.RelayAddr = ov.RelayAddr
		out.UseTLS = ov.UseTLS
		// Clients auto-use public STUN when center traffic traverses Cloudflare Tunnel.
		out.STUNAddr = ""
		out.STUNAltAddr = ""
	}
	return out
}

func (s *Server) effectiveRelayNode() (types.RelayNode, bool) {
	eff := s.effectiveEndpoints()
	if eff.RelayAddr == "" {
		return types.RelayNode{}, false
	}
	return types.RelayNode{
		ID:          "default",
		Region:      "primary",
		Host:        eff.PublicHost,
		RelayAddr:   eff.RelayAddr,
		STUNAddr:    eff.STUNAddr,
		STUNAltAddr: eff.STUNAltAddr,
		UseTLS:      eff.UseTLS,
	}, true
}

func (s *Server) loadCFTunnelConfig() store.CFTunnelConfig {
	if s.platform != nil {
		if cfg, ok := s.platform.CFTunnel(); ok {
			return cfg
		}
	}
	return s.store.CFTunnel()
}

func (s *Server) saveCFTunnelConfig(cfg store.CFTunnelConfig, audit store.AuditEntry) error {
	if s.platform != nil {
		if err := s.platform.SaveCFTunnel(cfg); err != nil {
			return err
		}
		s.tenantRuntime.audit(audit.Actor, audit.Action, audit.Target, audit.Result, audit.Detail)
		return nil
	}
	return s.store.SaveCFTunnel(cfg, audit)
}

func cftunnelSettingsFromStore(cfg store.CFTunnelConfig) cftunnel.Settings {
	return cftunnel.Settings{
		Mode:         cfg.Mode,
		Token:        cfg.Token,
		PublicHost:   cfg.PublicHost,
		AutoDownload: cfg.AutoDownload,
		UpdatedAt:    cfg.UpdatedAt,
	}
}

func cftunnelStatusFromStore(cfg store.CFTunnelConfig) cftunnel.Status {
	mode := cfg.Mode
	if mode == "" {
		mode = "off"
	}
	st := cftunnel.Status{
		Mode:            mode,
		Running:         false,
		PublicHost:      cfg.PublicHost,
		TokenConfigured: cfg.Token != "",
		AutoDownload:    cfg.AutoDownload,
		UpdatedAt:       cfg.UpdatedAt,
	}
	if mode == "named" && cfg.PublicHost != "" {
		st.PublicURL = "https://" + cfg.PublicHost
	}
	return st
}

func (a *webAdmin) mergedCFTunnelStatus() cftunnel.Status {
	stored := a.server.loadCFTunnelConfig()
	out := cftunnelStatusFromStore(stored)

	ctrl := a.server.getCFTunnelController()
	if ctrl == nil {
		return out
	}
	live := ctrl.Status()
	if live.CLIControlled {
		return live
	}

	out.Running = live.Running
	out.LastError = live.LastError
	out.CLIControlled = false
	switch out.Mode {
	case "quick":
		out.PublicURL = live.PublicURL
		out.PublicHost = live.PublicHost
	case "named":
		if live.PublicHost != "" {
			out.PublicHost = live.PublicHost
		}
		if live.PublicURL != "" {
			out.PublicURL = live.PublicURL
		}
	default:
		out.PublicURL = ""
	}
	if out.UpdatedAt.IsZero() {
		out.UpdatedAt = live.UpdatedAt
	}
	return out
}

func (a *webAdmin) getCFTunnel(w http.ResponseWriter, r *http.Request, s webSession) {
	writeJSON(w, http.StatusOK, a.mergedCFTunnelStatus())
}

type putCFTunnelRequest struct {
	Mode         string `json:"mode"`
	Token        string `json:"token"`
	ClearToken   bool   `json:"clearToken"`
	PublicHost   string `json:"publicHost"`
	AutoDownload *bool  `json:"autoDownload"`
}

func (a *webAdmin) putCFTunnel(w http.ResponseWriter, r *http.Request, s webSession) {
	ctrl := a.server.getCFTunnelController()
	if ctrl != nil && ctrl.Status().CLIControlled {
		apiError(w, http.StatusConflict, "cli_controlled", "Cloudflare Tunnel is controlled by startup flags")
		return
	}

	var req putCFTunnelRequest
	if err := readStrict(w, r, adminJSONLimit, &req); err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", "invalid cloudflare tunnel settings payload")
		return
	}

	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "off"
	}
	switch mode {
	case "off", "quick", "named":
	default:
		apiError(w, http.StatusBadRequest, "invalid_mode", "mode must be off, quick, or named")
		return
	}

	rawHost := strings.TrimSpace(req.PublicHost)
	publicHost := cftunnel.NormalizePublicHost(rawHost)
	if rawHost != "" && publicHost == "" {
		apiError(w, http.StatusBadRequest, "invalid_public_host", "invalid public hostname")
		return
	}
	if mode == "named" && !cftunnel.ValidNamedHost(publicHost) {
		apiError(w, http.StatusBadRequest, "public_host_required", "named tunnel mode requires a public DNS hostname")
		return
	}

	a.server.cfUpdateMu.Lock()
	defer a.server.cfUpdateMu.Unlock()
	if r.Context().Err() != nil {
		return
	}
	existing := a.server.loadCFTunnelConfig()
	token := strings.TrimSpace(req.Token)
	if req.ClearToken {
		token = ""
	} else if token == "" {
		token = existing.Token
	}

	if mode == "named" && token == "" {
		apiError(w, http.StatusBadRequest, "token_required", "Cloudflare Tunnel token is required for named tunnel mode")
		return
	}

	autoDownload := existing.AutoDownload
	if req.AutoDownload != nil {
		autoDownload = *req.AutoDownload
	}

	nextCfg := store.CFTunnelConfig{
		Mode:         mode,
		Token:        token,
		PublicHost:   publicHost,
		AutoDownload: autoDownload,
	}

	detail := fmt.Sprintf("mode=%s", nextCfg.Mode)
	if nextCfg.PublicHost != "" {
		detail += " host=" + nextCfg.PublicHost
	}
	if err := a.server.saveCFTunnelConfig(nextCfg, store.AuditEntry{
		Actor:  actor(s),
		Action: "cftunnel.update",
		Target: nextCfg.Mode,
		Result: "success",
		Detail: detail,
	}); err != nil {
		log.Printf("[web-admin] save cftunnel config: %v", err)
		apiError(w, http.StatusInternalServerError, "storage", "could not persist Cloudflare Tunnel settings")
		return
	}

	saved := a.server.loadCFTunnelConfig()
	if ctrl == nil {
		writeJSON(w, http.StatusOK, cftunnelStatusFromStore(saved))
		return
	}

	status, err := ctrl.Apply(r.Context(), cftunnelSettingsFromStore(saved))
	if err != nil {
		safeMsg := cftunnel.RedactToken(err.Error(), saved.Token)
		a.server.audit(actor(s), "cftunnel.apply", saved.Mode, "failure", safeMsg)
		apiError(w, http.StatusBadGateway, "cftunnel_apply_failed", safeMsg)
		return
	}
	if status.UpdatedAt.IsZero() {
		status.UpdatedAt = saved.UpdatedAt
	}
	status.TokenConfigured = saved.Token != ""
	writeJSON(w, http.StatusOK, status)
}
