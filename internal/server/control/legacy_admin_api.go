package control

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/server/acl"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/types"
)

// --- Legacy / Controller Admin Handlers ---

func (s *Server) handleAdminStatus(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeFromRequest(r)
	nodes := rt.overlayPresence(rt.store.ListNodes())
	onlineCount := 0
	for _, n := range nodes {
		if n.Node.Online {
			onlineCount++
		}
	}
	var relayClients int
	var relayFrames, relayBytes uint64
	if s.platform != nil {
		rs := s.relay.TenantStats(rt.tenantID)
		relayClients, relayFrames, relayBytes = rs.ActiveSessions, rs.ForwardedFrames, rs.ForwardedBytes
	} else {
		relayClients, relayFrames, relayBytes = s.relay.Stats()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"totalNodes":           len(nodes),
		"onlineNodes":          onlineCount,
		"revision":             rt.revision.Load(),
		"relayConnectedNodes":  relayClients,
		"relayForwardedFrames": relayFrames,
		"relayForwardedBytes":  relayBytes,
	})
}

func (s *Server) handleAdminListNodes(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeFromRequest(r)
	if _, locked := rt.store.OwnerTrust(); locked {
		_, verified, records := rt.store.OwnerTopology()
		records = rt.overlayPresence(records)
		writeJSON(w, http.StatusOK, ownerMembers(verified, records))
		return
	}
	stored := rt.overlayPresence(rt.store.ListNodes())
	nodes := make([]types.PeerNode, 0, len(stored))
	for _, sn := range stored {
		n := sn.Node
		n.AllowedIPs = buildAllowedIPs(n)
		nodes = append(nodes, n)
	}
	writeJSON(w, http.StatusOK, nodes)
}

func (s *Server) handleAdminDeleteNode(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeFromRequest(r)
	idNum, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	deleted, err := rt.store.DeleteNode(types.NodeID(idNum))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Immediately kick active Relay and MapStream connections for the revoked node!
	rt.disconnectNodeSessions(deleted.Node.NodeKey)
	if s.presence != nil {
		s.presence.Delete(rt.tenantID, deleted.Node.NodeKey)
	}
	rt.ipam.Release(deleted.Node.IPv4)
	rt.broadcastTopologyChange()
	writeJSON(w, http.StatusOK, map[string]any{"deleted": idNum})
}

// handleAdminRekeyNode provides an administrator-authenticated recovery flow to rotate a node's NodeToken
// (and optionally replace its NodeKey/MachineKey) without allowing ordinary PreAuthKeys to hijack nodes.
func (s *Server) handleAdminRekeyNode(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeFromRequest(r)
	idNum, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	var req struct {
		MachineKey types.PublicKey `json:"machineKey,omitempty"`
		NodeKey    types.PublicKey `json:"nodeKey,omitempty"`
	}
	if r.ContentLength != 0 {
		if err := decodeBoundedJSON(w, r, maxControlJSONBytes, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid json")
			return
		}
	}

	sn, oldKey, err := rt.store.RekeyNode(types.NodeID(idNum), req.MachineKey, req.NodeKey)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "node not found")
		case errors.Is(err, store.ErrKeyConflict):
			writeError(w, http.StatusConflict, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "could not persist node rekey")
		}
		return
	}
	rt.disconnectNodeSessions(oldKey)
	if s.presence != nil {
		s.presence.Delete(rt.tenantID, oldKey)
	}
	rt.broadcastTopologyChange()
	writeJSON(w, http.StatusOK, map[string]any{
		"nodeId":    sn.Node.ID,
		"nodeToken": s.wrapNodeToken(rt.tenantID, sn.NodeToken),
		"node":      sn.Node,
	})
}

func (s *Server) handleAdminRenameNode(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeFromRequest(r)
	idNum, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := decodeBoundedJSON(w, r, maxControlJSONBytes, &req); err != nil || strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "valid name is required")
		return
	}
	sn, err := rt.store.RenameNode(types.NodeID(idNum), req.Name)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		if errors.Is(err, store.ErrNameConflict) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	rt.broadcastTopologyChange()
	writeJSON(w, http.StatusOK, sn.Node)
}

func (s *Server) handleAdminApproveRoutes(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeFromRequest(r)
	idNum, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	var req struct {
		Routes []netip.Prefix `json:"routes"`
	}
	if err := decodeBoundedJSON(w, r, maxControlJSONBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if len(req.Routes) > maxRoutesPerNode {
		writeError(w, http.StatusBadRequest, "too many routes")
		return
	}
	normalized := make([]netip.Prefix, 0, len(req.Routes))
	for _, pfx := range req.Routes {
		if !pfx.IsValid() {
			writeError(w, http.StatusBadRequest, "invalid route prefix")
			return
		}
		if types.OverlapsOverlayOrSpecial(pfx) {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("route %s is mapped or overlaps protected address space", pfx))
			return
		}
		normalized = append(normalized, pfx.Masked())
	}

	sn, err := rt.store.SetApprovedRoutes(types.NodeID(idNum), normalized)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
		} else {
			writeError(w, http.StatusInternalServerError, "could not persist route approvals")
		}
		return
	}
	sn.Node.AllowedIPs = buildAllowedIPs(sn.Node)
	rt.broadcastTopologyChange()
	writeJSON(w, http.StatusOK, sn.Node)
}

func (s *Server) handleAdminListKeys(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeFromRequest(r)
	writeJSON(w, http.StatusOK, rt.store.ListPreAuthKeys())
}

func (s *Server) handleAdminCreateKey(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeFromRequest(r)
	var req struct {
		Label      string   `json:"label"`
		Reusable   bool     `json:"reusable"`
		Ephemeral  bool     `json:"ephemeral"`
		Tags       []string `json:"tags"`
		TTLSeconds int64    `json:"ttlSeconds"`
		Direct     bool     `json:"direct"`
	}
	if r.ContentLength != 0 {
		if err := decodeBoundedJSON(w, r, maxControlJSONBytes, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid json")
			return
		}
	}
	if req.Direct {
		writeError(w, http.StatusForbidden, "one-time invitations require a managed signing administrator")
		return
	}
	ttl := 24 * time.Hour
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	pak, err := rt.CreateEnrollmentKey(req.Label, req.Reusable, req.Ephemeral, req.Tags, ttl)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, pak)
}

func (s *Server) handleAdminRevokeKey(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeFromRequest(r)
	id := r.PathValue("id")
	if err := rt.store.RevokePreAuthKey(id); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": id})
}

func (s *Server) handleAdminGetACL(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeFromRequest(r)
	writeJSON(w, http.StatusOK, rt.store.GetACLPolicy())
}

func (s *Server) handleAdminPutACL(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeFromRequest(r)
	var pol types.ACLPolicy
	if err := decodeBoundedJSON(w, r, maxACLJSONBytes, &pol); err != nil {
		writeError(w, http.StatusBadRequest, "invalid or oversized acl policy json")
		return
	}
	if err := acl.Validate(pol); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(pol.ACLs) > 0 {
		records := rt.store.ListNodes()
		peers := make([]types.PeerNode, 0, len(records))
		for _, record := range records {
			if !record.Node.KeyRevoked {
				peers = append(peers, record.Node)
			}
		}
		if _, err := acl.Compile(pol, peers); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if err := rt.store.SetACLPolicy(pol); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	rt.broadcastTopologyChange()
	writeJSON(w, http.StatusOK, pol)
}

func (s *Server) handleAdminPutDNS(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeFromRequest(r)
	var cfg types.DNSConfig
	if err := decodeBoundedJSON(w, r, maxControlJSONBytes, &cfg); err != nil {
		writeError(w, http.StatusBadRequest, "invalid dns config json")
		return
	}
	if cfg.MagicDNSSuffix == "" {
		cfg.MagicDNSSuffix = "ack.internal"
	}
	if err := rt.store.SetDNSConfig(cfg); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	rt.broadcastTopologyChange()
	writeJSON(w, http.StatusOK, cfg)
}
