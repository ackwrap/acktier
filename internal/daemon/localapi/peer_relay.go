package localapi

import (
	"net/http"

	"github.com/ackwrap/acktier/pkg/types"
)

func (s *Server) handleSetPeerRelay(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Peer      string                   `json:"peer"`
		PeerRelay string                   `json:"peerRelay"`
		Hops      []types.PeerRelayHopSpec `json:"hops"`
	}
	if err := decodeLocalJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid peer relay request")
		return
	}
	if err := s.eng.SetPeerRelayPath(req.Peer, req.PeerRelay, req.Hops); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
