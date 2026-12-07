package control

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/types"
)

const trustedNodePairingTTL = 15 * time.Minute

func trustedNodePairingHash(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

func (a *webAdmin) beginTrustedNodePairing(w http.ResponseWriter, r *http.Request, s webSession) {
	rt := a.server.runtimeFromRequest(r)
	var raw [24]byte
	_, _ = rand.Read(raw[:])
	code := base64.RawURLEncoding.EncodeToString(raw[:])
	expires := time.Now().UTC().Add(trustedNodePairingTTL)
	if err := rt.store.BeginTrustedNodePairing(trustedNodePairingHash(code), expires,
		store.AuditEntry{Actor: actor(s), Action: "owner.wait_for_trusted_node", Result: "success"}); err != nil {
		if errors.Is(err, store.ErrOwnerAlreadySet) {
			apiError(w, http.StatusConflict, "already_bound", "The center already has a signing mode.")
		} else {
			apiError(w, http.StatusInternalServerError, "storage", "Could not save the pending pairing.")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": code, "expiresAt": expires})
}

func (a *webAdmin) cancelTrustedNodePairing(w http.ResponseWriter, r *http.Request, s webSession) {
	rt := a.server.runtimeFromRequest(r)
	err := rt.store.CancelTrustedNodePairing(
		store.AuditEntry{Actor: actor(s), Action: "owner.cancel_trusted_node_pairing", Result: "success"})
	switch {
	case errors.Is(err, store.ErrOwnerAlreadySet):
		apiError(w, http.StatusConflict, "already_bound", "The center already has a signing mode.")
	case err != nil:
		apiError(w, http.StatusInternalServerError, "storage", "Could not cancel the pending pairing.")
	default:
		writeJSON(w, http.StatusOK, a.infoFor(r, &s, rt))
	}
}

func (rt *tenantRuntime) requireTrustedPairCode(w http.ResponseWriter, r *http.Request) (string, bool) {
	w.Header().Set("Cache-Control", "no-store")
	if !rt.server.adminTransportOK(r, rt.server.requestInfo(r)) {
		writeError(w, http.StatusForbidden, "trusted node pairing requires HTTPS or local loopback HTTP")
		return "", false
	}
	code := r.Header.Get(owner.TrustedNodePairCodeHeader)
	if len(code) == base64.RawURLEncoding.EncodedLen(24) {
		hash := trustedNodePairingHash(code)
		if rt.store.TrustedNodePairingAllowed(hash, time.Now()) {
			return hash, true
		}
	}
	writeError(w, http.StatusForbidden, "invalid, expired or used pairing code")
	return "", false
}

func (s *Server) handleTrustedNodePairChallenge(w http.ResponseWriter, r *http.Request) {
	rt, ok := s.resolvePairingTenant(w, r)
	if !ok {
		return
	}
	if _, ok := rt.requireTrustedPairCode(w, r); ok {
		writeJSON(w, http.StatusOK, owner.AdminChallenge{
			Challenge:     rt.controller.issue(),
			STUNAddr:      defaultLiteralIPPort(s.cfg.STUNAddr),
			STUNAltAddr:   defaultLiteralIPPort(s.cfg.STUNAltAddr),
			CenterNodeKey: s.centerNodeKeyFor(rt.tenantID),
		})
	}
}

func (s *Server) handleTrustedNodePair(w http.ResponseWriter, r *http.Request) {
	rt, ok := s.resolvePairingTenant(w, r)
	if !ok {
		return
	}
	hash, ok := rt.requireTrustedPairCode(w, r)
	if !ok {
		return
	}
	var req struct {
		Trust         owner.Trust              `json:"trust"`
		Authorization types.OwnerAuthorization `json:"authorization"`
	}
	raw, err := readBody(w, r, owner.MaxEnvelope+owner.MaxTrust)
	if err != nil || owner.DecodeJSON(bytes.NewReader(raw), &req) != nil || req.Trust.Validate() != nil {
		writeError(w, http.StatusBadRequest, "invalid signed pairing request")
		return
	}
	proof, parsed := owner.ParseAdminProof(r.Header.Get("Authorization"))
	challenge, valid := rt.controller.check(proof.Challenge)
	if !parsed || !valid || sha256.Sum256(raw) != proof.BodyHash ||
		!proof.Verify(req.Trust.PublicKey, req.Trust.NetworkID(), r.Method, r.URL.RequestURI()) || !rt.controller.consume(challenge) {
		writeError(w, http.StatusUnauthorized, "a fresh trusted node pairing signature is required")
		return
	}
	rt.managedMu.Lock()
	defer rt.managedMu.Unlock()
	centerKey := s.centerNodeKeyFor(rt.tenantID)
	if !centerKey.IsZero() {
		v, err := owner.Verify(req.Trust, req.Authorization)
		if err != nil || !v.HasFirstCenterNode(centerKey) {
			writeError(w, http.StatusBadRequest, "initial authorization must include the center node at the first overlay IPv4; update the trusted node before pairing")
			return
		}
	}
	version, err := rt.store.PairTrustedNode(hash, req.Trust, req.Authorization, time.Now())
	switch {
	case errors.Is(err, store.ErrTrustedNodePairing):
		writeError(w, http.StatusForbidden, "invalid, expired or used pairing code")
	case errors.Is(err, store.ErrOwnerInvalid), errors.Is(err, owner.ErrRollback):
		writeError(w, http.StatusBadRequest, "initial authorization must be signed by the trusted node")
	case err != nil:
		writeError(w, http.StatusInternalServerError, "could not persist trusted node binding")
	default:
		rt.notifyOwnerPublication(nil)
		writeJSON(w, http.StatusOK, map[string]uint64{"version": version})
	}
}

// The trusted node uses the normal control listener. A Web session, enrollment
// credential, node token or delegated management credential grants no access.
func (s *Server) mountTrustedNodeAPI(mux *http.ServeMux) {
	const path = owner.TrustedNodeAPIPath
	mux.HandleFunc("GET "+owner.TrustedNodePairPath+"/challenge", s.handleTrustedNodePairChallenge)
	mux.HandleFunc("POST "+owner.TrustedNodePairPath, s.handleTrustedNodePair)
	mux.HandleFunc("GET "+path+"/challenge", func(w http.ResponseWriter, r *http.Request) {
		s.serveControllerChallenge(w, r, true)
	})
	protect := func(handler http.HandlerFunc) http.HandlerFunc {
		return s.requireSignedController(handler, true)
	}
	mux.HandleFunc("GET "+path+"/owner/requests", protect(s.handleOwnerRequests))
	mux.HandleFunc("DELETE "+path+"/owner/requests/{key}", protect(s.handleRejectOwnerRequest))
	mux.HandleFunc("GET "+path+"/owner/authorization", protect(s.handleGetOwnerPublication))
	mux.HandleFunc("PUT "+path+"/owner/authorization", protect(s.handleControllerPublication))
	mux.HandleFunc("GET "+path+"/nodes", protect(s.handleAdminListNodes))
	mux.HandleFunc("GET "+path+"/keys", protect(s.handleAdminListKeys))
	mux.HandleFunc("POST "+path+"/keys", protect(s.handleControllerCreateKey))
	mux.HandleFunc("DELETE "+path+"/keys/{id}", protect(s.handleControllerRevokeKey))
}
