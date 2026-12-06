package localapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/engine"
	"github.com/ackwrap/acktier/pkg/types"
)

func decodeOptionalLocalJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxLocalAPIBody)
	err := json.NewDecoder(r.Body).Decode(dst)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func p2pErrorStatus(err error) int {
	if err == nil {
		return http.StatusOK
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "not the admin"),
		strings.Contains(msg, "admin keys are not available"):
		return http.StatusConflict
	case strings.Contains(msg, "invalid"),
		strings.Contains(msg, "expired"),
		strings.Contains(msg, "passphrase"),
		strings.Contains(msg, "missing"),
		strings.Contains(msg, "required"),
		strings.Contains(msg, "must not be"),
		strings.Contains(msg, "no pending join"),
		strings.Contains(msg, "not found"),
		strings.Contains(msg, "unsupported"),
		strings.Contains(msg, "mismatch"),
		strings.Contains(msg, "malformed"),
		strings.Contains(msg, "too large"),
		strings.Contains(msg, "too short"),
		strings.Contains(msg, "decode"):
		return http.StatusBadRequest
	default:
		return http.StatusInternalServerError
	}
}

func (s *Server) handleP2PStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.eng.DecentralizedStatus())
}

func (s *Server) handleP2PInit(w http.ResponseWriter, r *http.Request) {
	var req engine.DecentralizedInitRequest
	if err := decodeOptionalLocalJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	st, err := s.eng.InitDecentralized(ctx, req)
	if err != nil {
		s.logs.Add("ERROR", "p2p", fmt.Sprintf("init decentralized failed: %v", err))
		writeError(w, p2pErrorStatus(err), err.Error())
		return
	}
	s.logs.Add("INFO", "p2p", fmt.Sprintf("initialized decentralized mesh %s (policy v%d)", st.NetworkID, st.PolicyVersion))
	s.NotifyWatchers()
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleP2PInvite(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TTLSeconds  int64 `json:"ttlSeconds"`
		AutoApprove bool  `json:"autoApprove"`
	}
	if err := decodeOptionalLocalJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.TTLSeconds < 0 {
		writeError(w, http.StatusBadRequest, "ttlSeconds must not be negative")
		return
	}
	ttl := time.Duration(req.TTLSeconds) * time.Second
	uri, inv, err := s.eng.CreateDecentralizedInvite(ttl, req.AutoApprove)
	if err != nil {
		writeError(w, p2pErrorStatus(err), err.Error())
		return
	}
	ds := s.eng.DecentralizedStatus()
	writeJSON(w, http.StatusOK, map[string]any{
		"uri":         uri,
		"joinCode":    inv.JoinCode,
		"networkId":   ds.NetworkID,
		"expiresAt":   time.Unix(inv.ExpiresAt, 0).UTC(),
		"autoApprove": req.AutoApprove,
	})
}

func (s *Server) handleP2PJoin(w http.ResponseWriter, r *http.Request) {
	var req engine.DecentralizedJoinRequest
	if err := decodeLocalJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if strings.TrimSpace(req.Invite) == "" {
		writeError(w, http.StatusBadRequest, "invite is required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	st, err := s.eng.JoinDecentralized(ctx, req)
	if err != nil {
		s.logs.Add("ERROR", "p2p", fmt.Sprintf("join decentralized failed: %v", err))
		writeError(w, p2pErrorStatus(err), err.Error())
		return
	}
	s.logs.Add("INFO", "p2p", fmt.Sprintf("joining decentralized mesh %s", st.NetworkID))
	s.NotifyWatchers()
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleP2PApprove(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NodeKey string `json:"nodeKey"`
	}
	if err := decodeLocalJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	pk, err := types.ParsePublicKey(strings.TrimSpace(req.NodeKey))
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid nodeKey: %v", err))
		return
	}
	if err := s.eng.ApproveDecentralizedJoin(pk); err != nil {
		writeError(w, p2pErrorStatus(err), err.Error())
		return
	}
	st := s.eng.DecentralizedStatus()
	s.logs.Add("INFO", "p2p", fmt.Sprintf("approved peer %s (policy v%d)", pk.ShortString(), st.PolicyVersion))
	s.NotifyWatchers()
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleP2PRevoke(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NodeKey string `json:"nodeKey"`
	}
	if err := decodeLocalJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	pk, err := types.ParsePublicKey(strings.TrimSpace(req.NodeKey))
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid nodeKey: %v", err))
		return
	}
	if err := s.eng.RevokeDecentralizedMember(pk); err != nil {
		writeError(w, p2pErrorStatus(err), err.Error())
		return
	}
	st := s.eng.DecentralizedStatus()
	s.logs.Add("INFO", "p2p", fmt.Sprintf("revoked peer %s (policy v%d)", pk.ShortString(), st.PolicyVersion))
	s.NotifyWatchers()
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleP2PRecoveryExport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Passphrase string `json:"passphrase"`
	}
	if err := decodeLocalJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.Passphrase == "" {
		writeError(w, http.StatusBadRequest, "passphrase is required")
		return
	}
	blob, err := s.eng.ExportDecentralizedRecovery(req.Passphrase)
	if err != nil {
		writeError(w, p2pErrorStatus(err), err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"recovery": json.RawMessage(blob),
	})
}

func (s *Server) handleP2PRecoveryImport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Recovery   json.RawMessage `json:"recovery"`
		Passphrase string          `json:"passphrase"`
		Hostname   string          `json:"hostname,omitempty"`
		AutoIPv6   bool            `json:"autoIpv6,omitempty"`
		Relays     []string        `json:"relays,omitempty"`
		MinVersion uint64          `json:"minVersion,omitempty"`
	}
	if err := decodeLocalJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	recoveryBytes, err := decodeRecoveryField(req.Recovery)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Passphrase == "" {
		writeError(w, http.StatusBadRequest, "passphrase is required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	st, err := s.eng.ImportDecentralizedRecovery(ctx, engine.DecentralizedRecoveryImportRequest{
		Recovery:   recoveryBytes,
		Passphrase: req.Passphrase,
		Hostname:   req.Hostname,
		AutoIPv6:   req.AutoIPv6,
		Relays:     req.Relays,
		MinVersion: req.MinVersion,
	})
	if err != nil {
		s.logs.Add("ERROR", "p2p", fmt.Sprintf("recovery import failed: %v", err))
		writeError(w, p2pErrorStatus(err), err.Error())
		return
	}
	s.logs.Add("INFO", "p2p", fmt.Sprintf("restored decentralized admin for %s (policy v%d)", st.NetworkID, st.PolicyVersion))
	s.NotifyWatchers()
	writeJSON(w, http.StatusOK, st)
}

func decodeRecoveryField(raw json.RawMessage) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, errors.New("recovery bundle is required")
	}
	if trimmed[0] == '"' {
		var b []byte
		if err := json.Unmarshal(trimmed, &b); err == nil && len(b) > 0 {
			return b, nil
		}
		var s string
		if err := json.Unmarshal(trimmed, &s); err == nil && strings.TrimSpace(s) != "" {
			return []byte(s), nil
		}
		return nil, errors.New("invalid recovery bundle encoding")
	}
	return trimmed, nil
}
