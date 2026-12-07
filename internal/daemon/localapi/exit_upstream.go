package localapi

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/exitupstream"
)

func (s *Server) handleGetExitUpstream(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.eng.ExitUpstreamStatus())
}

func (s *Server) handleSetExitUpstream(w http.ResponseWriter, r *http.Request) {
	var cfg exitupstream.Config
	if err := decodeLocalJSON(w, r, &cfg); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	st, err := s.eng.SetExitUpstream(ctx, cfg)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if st.Enabled {
		s.logs.Add("INFO", "exit-upstream", fmt.Sprintf("exit upstream configured (mode=%s, pool=%d, active=%s)", st.Mode, st.PoolSize, st.ActiveProxy))
	} else {
		s.logs.Add("INFO", "exit-upstream", "exit upstream cleared")
	}
	s.NotifyWatchers()
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleRotateExitUpstream(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	st, err := s.eng.RotateExitUpstream(ctx)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.logs.Add("INFO", "exit-upstream", fmt.Sprintf("exit upstream rotated (active=%s, pool=%d)", st.ActiveProxy, st.PoolSize))
	s.NotifyWatchers()
	writeJSON(w, http.StatusOK, st)
}
