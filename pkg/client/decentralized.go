package client

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/engine"
	"github.com/ackwrap/acktier/pkg/types"
)

// Re-export decentralized zero-Center types so SDK callers never import internal packages.
type (
	DecentralizedInitRequest           = engine.DecentralizedInitRequest
	DecentralizedJoinRequest           = engine.DecentralizedJoinRequest
	DecentralizedRecoveryImportRequest = engine.DecentralizedRecoveryImportRequest
	DecentralizedStatus                = engine.DecentralizedStatus
	DecentralizedPolicySnapshot        = engine.DecentralizedPolicySnapshot
)

// DecentralizedInviteResponse represents a minted acktier-p2p://v1/ invite URI
// returned by POST /local/v1/p2p/invite or Node.CreateDecentralizedInvite.
type DecentralizedInviteResponse struct {
	URI         string    `json:"uri"`
	JoinCode    string    `json:"joinCode"`
	NetworkID   string    `json:"networkId"`
	ExpiresAt   time.Time `json:"expiresAt"`
	AutoApprove bool      `json:"autoApprove"`
}

// InitDecentralized initializes a new zero-Center decentralized mesh on this Node as admin.
func (n *Node) InitDecentralized(ctx context.Context, req DecentralizedInitRequest) (DecentralizedStatus, error) {
	st, err := n.eng.InitDecentralized(ctx, req)
	if err != nil {
		return DecentralizedStatus{}, err
	}
	n.emit(EventUp)
	return st, nil
}

// CreateDecentralizedInvite mints a signed single-use invite URI on the admin Node.
func (n *Node) CreateDecentralizedInvite(ttl time.Duration, autoApprove bool) (*DecentralizedInviteResponse, error) {
	uri, inv, err := n.eng.CreateDecentralizedInvite(ttl, autoApprove)
	if err != nil {
		return nil, err
	}
	ds := n.eng.DecentralizedStatus()
	return &DecentralizedInviteResponse{
		URI:         uri,
		JoinCode:    inv.JoinCode,
		NetworkID:   ds.NetworkID,
		ExpiresAt:   time.Unix(inv.ExpiresAt, 0).UTC(),
		AutoApprove: autoApprove,
	}, nil
}

// JoinDecentralized joins an existing zero-Center decentralized mesh using an invite URI.
func (n *Node) JoinDecentralized(ctx context.Context, req DecentralizedJoinRequest) (DecentralizedStatus, error) {
	st, err := n.eng.JoinDecentralized(ctx, req)
	if err != nil {
		return DecentralizedStatus{}, err
	}
	n.emit(EventUp)
	return st, nil
}

// ApproveDecentralizedJoin approves a pending peer join request on the admin Node.
func (n *Node) ApproveDecentralizedJoin(nodeKey types.PublicKey) error {
	if err := n.eng.ApproveDecentralizedJoin(nodeKey); err != nil {
		return err
	}
	if n.apiSrv != nil {
		n.apiSrv.NotifyWatchers()
	}
	return nil
}

// RevokeDecentralizedMember removes nodeKey from the decentralized mesh policy.
func (n *Node) RevokeDecentralizedMember(nodeKey types.PublicKey) error {
	if err := n.eng.RevokeDecentralizedMember(nodeKey); err != nil {
		return err
	}
	if n.apiSrv != nil {
		n.apiSrv.NotifyWatchers()
	}
	return nil
}

// DecentralizedPolicy returns the active owner policy JSON and checkpoint metadata
// when this Node is the admin of an active decentralized network.
func (n *Node) DecentralizedPolicy() (*DecentralizedPolicySnapshot, error) {
	return n.eng.DecentralizedPolicy()
}

// ErrDecentralizedPolicyConflict indicates that the draft's network or version
// changed. Reload DecentralizedPolicy and reconcile edits before retrying.
var ErrDecentralizedPolicyConflict = engine.ErrDecentralizedPolicyConflict

// PublishDecentralizedPolicy signs and broadcasts a complete policy edited from
// a DecentralizedPolicy snapshot. Pass the original snapshot's NetworkID and
// Version. New members must join by invitation, with approval when required.
func (n *Node) PublishDecentralizedPolicy(rawPolicy []byte, expectedNetworkID string, expectedVersion uint64) (DecentralizedStatus, error) {
	st, err := n.eng.PublishDecentralizedPolicy(rawPolicy, expectedNetworkID, expectedVersion)
	if err != nil {
		return DecentralizedStatus{}, err
	}
	if n.apiSrv != nil {
		n.apiSrv.NotifyWatchers()
	}
	return st, nil
}

// ExportDecentralizedRecovery exports an encrypted owner-recovery.json bundle.
func (n *Node) ExportDecentralizedRecovery(passphrase string) ([]byte, error) {
	return n.eng.ExportDecentralizedRecovery(passphrase)
}

// ImportDecentralizedRecovery restores admin control from an encrypted recovery bundle.
func (n *Node) ImportDecentralizedRecovery(ctx context.Context, req DecentralizedRecoveryImportRequest) (DecentralizedStatus, error) {
	st, err := n.eng.ImportDecentralizedRecovery(ctx, req)
	if err != nil {
		return DecentralizedStatus{}, err
	}
	n.emit(EventUp)
	return st, nil
}

// DecentralizedStatus returns the current decentralized mesh status of this Node.
func (n *Node) DecentralizedStatus() DecentralizedStatus {
	return n.eng.DecentralizedStatus()
}

// ResumeDecentralizedIfConfigured resumes a persisted zero-Center decentralized mesh on startup.
func (n *Node) ResumeDecentralizedIfConfigured(ctx context.Context) error {
	if err := n.eng.ResumeDecentralizedIfConfigured(ctx); err != nil {
		return err
	}
	if n.eng.DecentralizedStatus().Enabled {
		n.emit(EventUp)
	}
	return nil
}

// P2PStatus fetches the daemon's current decentralized mesh status.
func (c *DaemonClient) P2PStatus(ctx context.Context) (*DecentralizedStatus, error) {
	var out DecentralizedStatus
	if err := c.doJSON(ctx, http.MethodGet, "/local/v1/p2p/status", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// P2PInit initializes a new zero-Center decentralized mesh on the daemon.
func (c *DaemonClient) P2PInit(ctx context.Context, req DecentralizedInitRequest) (*DecentralizedStatus, error) {
	var out DecentralizedStatus
	if err := c.doJSON(ctx, http.MethodPost, "/local/v1/p2p/init", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// P2PInvite generates a signed invite URI on an admin daemon.
func (c *DaemonClient) P2PInvite(ctx context.Context, ttl time.Duration, autoApprove bool) (*DecentralizedInviteResponse, error) {
	var ttlSeconds int64
	if ttl > 0 {
		ttlSeconds = int64(ttl / time.Second)
		if ttlSeconds == 0 {
			ttlSeconds = 1
		}
	} else if ttl < 0 {
		ttlSeconds = -1
	}
	body := map[string]any{
		"ttlSeconds":  ttlSeconds,
		"autoApprove": autoApprove,
	}
	var out DecentralizedInviteResponse
	if err := c.doJSON(ctx, http.MethodPost, "/local/v1/p2p/invite", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// P2PJoin joins a decentralized mesh on the daemon using an invite URI.
func (c *DaemonClient) P2PJoin(ctx context.Context, req DecentralizedJoinRequest) (*DecentralizedStatus, error) {
	var out DecentralizedStatus
	if err := c.doJSON(ctx, http.MethodPost, "/local/v1/p2p/join", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// P2PApprove approves a pending peer node key on an admin daemon.
func (c *DaemonClient) P2PApprove(ctx context.Context, nodeKey string) (*DecentralizedStatus, error) {
	var out DecentralizedStatus
	if err := c.doJSON(ctx, http.MethodPost, "/local/v1/p2p/approve", map[string]string{
		"nodeKey": nodeKey,
	}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// P2PRevoke revokes an enrolled member node key on an admin daemon.
func (c *DaemonClient) P2PRevoke(ctx context.Context, nodeKey string) (*DecentralizedStatus, error) {
	var out DecentralizedStatus
	if err := c.doJSON(ctx, http.MethodPost, "/local/v1/p2p/revoke", map[string]string{
		"nodeKey": nodeKey,
	}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// P2PRecoveryExport exports the encrypted owner-recovery.json bytes from an admin daemon.
func (c *DaemonClient) P2PRecoveryExport(ctx context.Context, passphrase string) ([]byte, error) {
	var out struct {
		Recovery json.RawMessage `json:"recovery"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/local/v1/p2p/recovery/export", map[string]string{
		"passphrase": passphrase,
	}, &out); err != nil {
		return nil, err
	}
	return bytes.Clone(out.Recovery), nil
}

// P2PRecoveryImport imports an encrypted owner-recovery.json bundle to restore admin control.
func (c *DaemonClient) P2PRecoveryImport(ctx context.Context, req DecentralizedRecoveryImportRequest) (*DecentralizedStatus, error) {
	payload := map[string]any{
		"passphrase": req.Passphrase,
	}
	trimmed := bytes.TrimSpace(req.Recovery)
	if len(trimmed) > 0 && json.Valid(trimmed) {
		payload["recovery"] = json.RawMessage(trimmed)
	} else {
		payload["recovery"] = req.Recovery
	}
	if req.Hostname != "" {
		payload["hostname"] = req.Hostname
	}
	if req.AutoIPv6 {
		payload["autoIpv6"] = true
	}
	if len(req.Relays) > 0 {
		payload["relays"] = req.Relays
	}
	if req.MinVersion > 0 {
		payload["minVersion"] = req.MinVersion
	}

	var out DecentralizedStatus
	if err := c.doJSON(ctx, http.MethodPost, "/local/v1/p2p/recovery/import", payload, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
