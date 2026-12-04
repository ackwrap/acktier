package localapi

import (
	"net/http"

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
		if err := s.eng.SaveTransportListeners(*requested); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		listeners = *requested
	}
	writeJSON(w, http.StatusOK, listeners)
}
