package localapi

import "net/http"

func (s *Server) handleSetPeerRelay(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Peer      string `json:"peer"`
		PeerRelay string `json:"peerRelay"`
	}
	if err := decodeLocalJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid peer relay request")
		return
	}
	if err := s.eng.SetPeerRelay(req.Peer, req.PeerRelay); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
