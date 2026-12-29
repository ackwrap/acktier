package localapi

import (
	"net/http"

	"github.com/ackwrap/acktier/pkg/types"
)

func (s *Server) handleICMPSimulation(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled *bool `json:"enabled"`
		MinMS   int   `json:"minMs"`
		MaxMS   int   `json:"maxMs"`
	}
	if err := decodeLocalJSON(w, r, &body); err != nil || body.Enabled == nil {
		writeError(w, http.StatusBadRequest, "expected enabled, minMs and maxMs")
		return
	}
	cfg := types.ICMPSimulation{Enabled: *body.Enabled, MinMS: body.MinMS, MaxMS: body.MaxMS}
	if err := cfg.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.eng.SetICMPSimulation(cfg); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.NotifyWatchers()
	writeJSON(w, http.StatusOK, cfg)
}
