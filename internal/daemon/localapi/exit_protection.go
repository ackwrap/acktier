package localapi

import (
	"errors"
	"net/http"

	"github.com/ackwrap/acktier/internal/daemon/engine"
)

func (s *Server) handleExitProtection(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ExitNode          *string  `json:"exitNode"`
		AllowLAN          *bool    `json:"allowLanAccess"`
		BlockDirectBypass *bool    `json:"blockDirectBypass"`
		ExitNoFallback    *bool    `json:"exitNoFallback"`
		Bypass            []string `json:"exitBypass"`
		BypassDomains     []string `json:"exitBypassDomains"`
		BypassCN          *bool    `json:"exitBypassCn"`
		BypassDNS         []string `json:"exitBypassDns"`
	}
	if err := decodeLocalJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "expected current exit node and both exit protection flags")
		return
	}
	hasGuards := req.BlockDirectBypass != nil || req.ExitNoFallback != nil
	hasBypassOpts := req.AllowLAN != nil || req.Bypass != nil || req.BypassDomains != nil || req.BypassCN != nil || req.BypassDNS != nil
	if hasGuards {
		if req.ExitNode == nil || req.BlockDirectBypass == nil || req.ExitNoFallback == nil {
			writeError(w, http.StatusBadRequest, "expected current exit node and both exit protection flags")
			return
		}
		if err := s.eng.SetExitProtection(*req.ExitNode, *req.BlockDirectBypass, *req.ExitNoFallback); err != nil {
			code := http.StatusBadRequest
			if errors.Is(err, engine.ErrExitChanged) {
				code = http.StatusConflict
			}
			writeError(w, code, err.Error())
			return
		}
	} else if !hasBypassOpts && req.ExitNode == nil {
		writeError(w, http.StatusBadRequest, "expected current exit node and both exit protection flags")
		return
	}
	if hasBypassOpts || (!hasGuards && req.ExitNode != nil) {
		var target string
		if req.ExitNode != nil {
			target = *req.ExitNode
		}
		if err := s.eng.ApplyExitNodeOptions(engine.ExitNodeOptions{
			Target:        target,
			KeepTarget:    req.ExitNode == nil || hasGuards,
			AllowLAN:      req.AllowLAN,
			Bypass:        req.Bypass,
			BypassDomains: req.BypassDomains,
			BypassCN:      req.BypassCN,
			BypassDNS:     req.BypassDNS,
		}); err != nil {
			code := http.StatusBadRequest
			if errors.Is(err, engine.ErrSelfExitNodeConflict) {
				code = http.StatusConflict
			}
			writeError(w, code, err.Error())
			return
		}
	}
	s.NotifyWatchers()
	appliedExit := s.eng.Status().ExitNode
	if req.ExitNode != nil {
		appliedExit = *req.ExitNode
	}
	writeJSON(w, http.StatusOK, map[string]string{"exitNode": appliedExit})
}
