package control

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"net/http"
	"time"

	"github.com/ackwrap/acktier/internal/enrollmentproof"
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/types"
)

type keylessJoinAuth struct {
	challenges *controllerAuth
	attempts   loginLimiter
}

type centerNodeRequest struct{}

// CenterNodeHandler serves the embedded node over a private loopback listener.
// Public keyless enrollment settings do not block the center's signed member.
func (s *Server) CenterNodeHandler() http.Handler {
	handler := s.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), centerNodeRequest{}, true)))
	})
}

const ownerTrustPath = "/api/v1/node/owner-trust"

func (s *Server) mountKeylessJoin(mux *http.ServeMux) {
	mux.HandleFunc("GET "+ownerTrustPath, s.handleOwnerTrust)
	mux.HandleFunc("GET "+enrollmentproof.ChallengePath, s.handleKeylessJoinChallenge)
}

func (rt *tenantRuntime) centerOwnerTrust() (owner.Trust, bool) {
	mode := rt.OwnerMode()
	if mode != "managed" && mode != "trusted-node" {
		return owner.Trust{}, false
	}
	return rt.store.OwnerTrust()
}

func (s *Server) handleOwnerTrust(w http.ResponseWriter, r *http.Request) {
	rt, _, ok := s.resolveNodeTenant(w, r, r.URL.Query().Get("ownerNetworkId"), "", "")
	if !ok {
		return
	}
	trust, ok := rt.centerOwnerTrust()
	if !ok {
		writeError(w, http.StatusNotFound, "owner trust is not configured on this center")
		return
	}
	writeJSON(w, http.StatusOK, types.OwnerTrustInfo{
		OwnerNetworkID: trust.NetworkID(),
		OwnerPublicKey: trust.PublicKey,
		MinimumVersion: trust.MinimumVersion,
	})
}

func (rt *tenantRuntime) keylessJoinTrust(r *http.Request) (owner.Trust, bool) {
	local := r.Context().Value(centerNodeRequest{}) != nil
	if rt.keyless == nil || (!local && rt.server.cfg.DisableKeylessJoin) {
		return owner.Trust{}, false
	}
	return rt.centerOwnerTrust()
}

func (s *Server) handleKeylessJoinChallenge(w http.ResponseWriter, r *http.Request) {
	rt, _, ok := s.resolveNodeTenant(w, r, r.URL.Query().Get("ownerNetworkId"), "", "")
	if !ok {
		return
	}
	trust, ok := rt.keylessJoinTrust(r)
	if !ok {
		writeError(w, http.StatusNotFound, "keyless join requests are not enabled")
		return
	}
	challenge := rt.keyless.challenges.issue()
	writeJSON(w, http.StatusOK, types.KeylessJoinChallenge{
		Challenge:      challenge,
		ServerKey:      rt.keyless.challengeKey(challenge).Public(),
		OwnerNetworkID: trust.NetworkID(),
		OwnerPublicKey: trust.PublicKey,
		MinimumVersion: trust.MinimumVersion,
	})
}

func (rt *tenantRuntime) checkKeylessJoin(w http.ResponseWriter, r *http.Request, req types.RegisterRequest, token string) bool {
	trust, ok := rt.keylessJoinTrust(r)
	network := ""
	if ok {
		network = trust.NetworkID()
	}
	local := r.Context().Value(centerNodeRequest{}) != nil
	centerKey := rt.server.centerNodeKeyFor(rt.tenantID)
	if network == "" || req.OwnerNetworkID != network || req.AuthKey != "" || token != "" ||
		(local && req.NodeKey != centerKey) {
		writeError(w, http.StatusUnauthorized, "keyless registration is not available for this request")
		return false
	}
	if !rt.keyless.attempts.reserve(rt.server.clientIP(r), time.Now()) {
		writeError(w, http.StatusTooManyRequests, "too many join attempts")
		return false
	}
	defer rt.keyless.attempts.release()
	if !rt.keyless.verify(req) {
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
