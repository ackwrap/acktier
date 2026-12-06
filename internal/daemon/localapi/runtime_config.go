package localapi

import (
	"context"
	"net/http"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/engine"
)

func (s *Server) handleRuntimeConfig(w http.ResponseWriter, r *http.Request) {
	var req engine.RuntimeConfigUpdate
	if err := decodeLocalJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := s.eng.UpdateRuntimeConfig(ctx, req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.logs.Add("INFO", "control", "updated runtime node settings without restart")
	s.NotifyWatchers()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
