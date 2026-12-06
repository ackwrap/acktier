package localapi

import (
	"context"
	"net/http"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

func (s *Server) handleTransportListeners(w http.ResponseWriter, r *http.Request) {
	listeners, supported := s.eng.SavedTransportListeners()
	if !supported {
		writeError(w, http.StatusNotFound, "the host owns the transport listener settings")
		return
	}
	if r.Method == http.MethodPut {
		var requested *types.TransportListeners
		if err := decodeLocalJSON(w, r, &requested); err != nil || requested == nil {
			writeError(w, http.StatusBadRequest, "invalid transport listener settings")
			return
		}
		if err := requested.Validate(); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		applyLive := r.URL.Query().Get("apply") == "1" || r.URL.Query().Get("apply") == "true"
		if applyLive {
			ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
			defer cancel()
			if err := s.eng.ApplyTransportListeners(ctx, *requested); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			s.logs.Add("INFO", "transport", "rebound transport listeners without restart")
			s.NotifyWatchers()
		} else {
			if err := s.eng.SaveTransportListeners(*requested); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
		listeners = *requested
	}
	writeJSON(w, http.StatusOK, listeners)
}
