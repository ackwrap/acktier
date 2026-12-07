package localapi

import (
	"errors"
	"net/http"

	"github.com/ackwrap/acktier/internal/daemon/engine"
)

func (s *Server) handleExitProtection(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ExitNode          *string `json:"exitNode"`
		BlockDirectBypass *bool   `json:"blockDirectBypass"`
		ExitNoFallback    *bool   `json:"exitNoFallback"`
	}
	if err := decodeLocalJSON(w, r, &req); err != nil || req.ExitNode == nil || req.BlockDirectBypass == nil || req.ExitNoFallback == nil {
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
	s.NotifyWatchers()
	writeJSON(w, http.StatusOK, map[string]string{"exitNode": *req.ExitNode})
}
