package localapi

import (
	"context"
	"net/http"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

func (s *Server) handleExitPublication(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPut {
		var cfg types.ExitPublication
		if decodeLocalJSON(w, r, &cfg) != nil {
			writeError(w, 400, "invalid exit publication")
			return
		}
		if err := s.eng.SetExitPublication(cfg); err != nil {
			writeError(w, 400, err.Error())
			return
		}
		s.NotifyWatchers()
	}
	writeJSON(w, 200, s.eng.ExitPublication())
}

func (s *Server) handleExitChoices(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Target   string  `json:"target"`
		Expected string  `json:"expected"`
		ID       *string `json:"id"`
	}
	if decodeLocalJSON(w, r, &req) != nil || req.Target == "" {
		writeError(w, 400, "exit target required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 7*time.Second)
	defer cancel()
	if req.ID != nil {
		if err := s.eng.SelectInternetExit(ctx, req.Target, req.Expected, *req.ID); err != nil {
			writeError(w, 409, err.Error())
			return
		}
		writeJSON(w, 200, map[string]string{"selected": *req.ID})
		return
	}
	list, err := s.eng.InternetExits(ctx, req.Target)
	if err != nil {
		writeError(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, list)
}
