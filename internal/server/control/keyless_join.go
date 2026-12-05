package control

import (
	"crypto/hmac"
	"crypto/sha256"
	"net/http"
	"time"

	"github.com/ackwrap/acktier/internal/enrollmentproof"
	"github.com/ackwrap/acktier/pkg/types"
)

type keylessJoinAuth struct {
	challenges *controllerAuth
	attempts   loginLimiter
}

func (s *Server) mountKeylessJoin(mux *http.ServeMux) {
	mux.HandleFunc("GET "+enrollmentproof.ChallengePath, s.handleKeylessJoinChallenge)
}

func (s *Server) keylessJoinNetwork() string {
	if s.keyless == nil {
		return ""
	}
	mode := s.OwnerMode()
	if mode != "managed" && mode != "trusted-node" {
		return ""
	}
	trust, locked := s.store.OwnerTrust()
	if !locked {
		return ""
	}
	return trust.NetworkID()
}

func (s *Server) handleKeylessJoinChallenge(w http.ResponseWriter, r *http.Request) {
	network := s.keylessJoinNetwork()
	if network == "" {
		writeError(w, http.StatusNotFound, "keyless join requests are not enabled")
		return
	}
	challenge := s.keyless.challenges.issue()
	writeJSON(w, http.StatusOK, types.KeylessJoinChallenge{
		Challenge:      challenge,
		ServerKey:      s.keyless.challengeKey(challenge).Public(),
		OwnerNetworkID: network,
	})
}

func (s *Server) checkKeylessJoin(w http.ResponseWriter, r *http.Request, req types.RegisterRequest, token string) bool {
	network := s.keylessJoinNetwork()
	if network == "" || req.OwnerNetworkID != network || req.AuthKey != "" || token != "" {
		writeError(w, http.StatusUnauthorized, "keyless registration is not available for this request")
		return false
	}
	if !s.keyless.attempts.reserve(r.RemoteAddr, time.Now()) {
		writeError(w, http.StatusTooManyRequests, "too many join attempts")
		return false
	}
	defer s.keyless.attempts.release()
	if !s.keyless.verify(req) {
		writeError(w, http.StatusUnauthorized, "invalid, expired, or replayed keyless registration proof")
		return false
	}
	return true
}

func (a *keylessJoinAuth) challengeKey(challenge string) types.PrivateKey {
	mac := hmac.New(sha256.New, a.challenges.secret[:])
	_, _ = mac.Write([]byte("AckTier keyless challenge key v1\x00" + challenge))
	var key types.PrivateKey
	copy(key[:], mac.Sum(nil))
	return key
}

func (a *keylessJoinAuth) verify(req types.RegisterRequest) bool {
	proof := req.KeylessProof
	if len(proof.MAC) != sha256.Size || len(proof.Recovery) != 64 {
		return false
	}
	challenge, ok := a.challenges.check(proof.Challenge)
	if !ok {
		return false
	}
	key := a.challengeKey(proof.Challenge)
	machineSecret, err := key.SharedSecret(req.MachineKey)
	if err != nil {
		return false
	}
	nodeSecret, err := key.SharedSecret(req.NodeKey)
	if err != nil {
		return false
	}
	mac, err := enrollmentproof.MAC(req, machineSecret, nodeSecret)
	return err == nil && hmac.Equal(mac, proof.MAC) && a.challenges.consume(challenge)
}
