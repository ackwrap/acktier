package mobilevpn

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/gossip"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/secfile"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

// DecodeRecoveryBundle extracts raw encrypted recovery JSON bytes from a JSON
// field that may be either an embedded JSON object or a quoted/base64 string.
func DecodeRecoveryBundle(raw json.RawMessage) ([]byte, error) {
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

// P2PStatus returns the current decentralized mesh status, either from the
// running node or from persisted offline state without creating state files.
func (c *Controller) P2PStatus() (client.DecentralizedStatus, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.node != nil {
		return c.node.DecentralizedStatus(), nil
	}
	d, _, err := c.readDecentralizedStateLocked()
	if err != nil {
		return client.DecentralizedStatus{}, err
	}
	if d == nil || !d.Enabled {
		return client.DecentralizedStatus{}, nil
	}
	return offlineDecentralizedStatus(d), nil
}

// P2PInit initializes a new zero-Center decentralized mesh on this device as
// admin. When the mobile VPN is not running yet, it persists the admin state
// so Start() can immediately resume it when the user connects.
func (c *Controller) P2PInit(ctx context.Context, req client.DecentralizedInitRequest) (client.DecentralizedStatus, error) {
	if err := ctx.Err(); err != nil {
		return client.DecentralizedStatus{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.node != nil {
		c.clearPendingInviteLocked()
		return c.node.InitDecentralized(ctx, req)
	}

	stMgr, err := state.LoadOrCreate(c.statePath)
	if err != nil {
		return client.DecentralizedStatus{}, err
	}
	cur := stMgr.Get()
	hostname := strings.TrimSpace(req.Hostname)
	if hostname == "" {
		hostname = cur.Hostname
	}
	relays := normalizeP2PStrings(req.Relays)

	admin, err := gossip.CreateNetwork(cur.NodeKey.Public(), hostname, req.AutoIPv6, time.Now().UTC())
	if err != nil {
		return client.DecentralizedStatus{}, err
	}
	env, _ := admin.CurrentAuthorization()
	policy := admin.Policy()
	priv := admin.OwnerPrivateKey()
	defer clear(priv)
	pub := priv.Public().(ed25519.PublicKey)
	rvKey := admin.RendezvousKey()

	if err := stMgr.Update(func(s *state.ConfigState) {
		s.Hostname = hostname
		s.WantRunning = true
		s.Decentralized = &state.DecentralizedState{
			Enabled:       true,
			IsAdmin:       true,
			OwnerPubKey:   bytes.Clone(pub),
			OwnerPrivKey:  bytes.Clone(priv),
			RendezvousKey: bytes.Clone(rvKey),
			Policy:        &policy,
			Authorization: &env,
			Relays:        slices.Clone(relays),
			AutoIPv6:      req.AutoIPv6,
		}
	}); err != nil {
		return client.DecentralizedStatus{}, fmt.Errorf("persist decentralized state: %w", err)
	}
	c.clearPendingInviteLocked()
	return offlineDecentralizedStatus(stMgr.Get().Decentralized), nil
}

// P2PJoin joins an existing zero-Center decentralized mesh via an invite URI.
// When offline, it validates the invite and persists the member state (plus
// the pending invite) so Start() submits the join request upon connecting.
func (c *Controller) P2PJoin(ctx context.Context, req client.DecentralizedJoinRequest) (client.DecentralizedStatus, error) {
	if err := ctx.Err(); err != nil {
		return client.DecentralizedStatus{}, err
	}
	req.Invite = strings.TrimSpace(req.Invite)
	if req.Invite == "" {
		return client.DecentralizedStatus{}, errors.New("invite is required")
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.node != nil {
		c.clearPendingInviteLocked()
		return c.node.JoinDecentralized(ctx, req)
	}

	inv, err := gossip.DecodeInvite(req.Invite, time.Now().UTC())
	if err != nil {
		return client.DecentralizedStatus{}, err
	}
	stMgr, err := state.LoadOrCreate(c.statePath)
	if err != nil {
		return client.DecentralizedStatus{}, err
	}
	cur := stMgr.Get()
	hostname := strings.TrimSpace(req.Hostname)
	if hostname == "" {
		hostname = cur.Hostname
	}
	relays := normalizeP2PStrings(inv.Relays)

	if err := stMgr.Update(func(s *state.ConfigState) {
		s.Hostname = hostname
		s.WantRunning = true
		s.Decentralized = &state.DecentralizedState{
			Enabled:       true,
			IsAdmin:       false,
			OwnerPubKey:   bytes.Clone(inv.OwnerPubKey),
			RendezvousKey: bytes.Clone(inv.RendezvousKey),
			Relays:        slices.Clone(relays),
		}
	}); err != nil {
		return client.DecentralizedStatus{}, fmt.Errorf("persist decentralized join state: %w", err)
	}
	if err := c.savePendingInviteLocked(client.DecentralizedJoinRequest{
		Invite:   req.Invite,
		Hostname: hostname,
	}); err != nil {
		return client.DecentralizedStatus{}, fmt.Errorf("persist pending decentralized invite: %w", err)
	}
	return offlineDecentralizedStatus(stMgr.Get().Decentralized), nil
}

// P2PInvite mints a signed invite URI on a running decentralized admin node.
func (c *Controller) P2PInvite(ttl time.Duration, autoApprove bool) (client.DecentralizedInviteResponse, error) {
	if ttl < 0 {
		return client.DecentralizedInviteResponse{}, errors.New("ttlSeconds must not be negative")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.node == nil {
		return client.DecentralizedInviteResponse{}, ErrNotRunning
	}
	inv, err := c.node.CreateDecentralizedInvite(ttl, autoApprove)
	if err != nil {
		return client.DecentralizedInviteResponse{}, err
	}
	return *inv, nil
}

// P2PApprove approves a pending peer join request on a running admin node.
func (c *Controller) P2PApprove(nodeKey string) (client.DecentralizedStatus, error) {
	pk, err := types.ParsePublicKey(strings.TrimSpace(nodeKey))
	if err != nil {
		return client.DecentralizedStatus{}, fmt.Errorf("invalid nodeKey: %w", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.node == nil {
		return client.DecentralizedStatus{}, ErrNotRunning
	}
	if err := c.node.ApproveDecentralizedJoin(pk); err != nil {
		return client.DecentralizedStatus{}, err
	}
	return c.node.DecentralizedStatus(), nil
}

// P2PRevoke removes an enrolled peer from a running decentralized admin node.
func (c *Controller) P2PRevoke(nodeKey string) (client.DecentralizedStatus, error) {
	pk, err := types.ParsePublicKey(strings.TrimSpace(nodeKey))
	if err != nil {
		return client.DecentralizedStatus{}, fmt.Errorf("invalid nodeKey: %w", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.node == nil {
		return client.DecentralizedStatus{}, ErrNotRunning
	}
	if err := c.node.RevokeDecentralizedMember(pk); err != nil {
		return client.DecentralizedStatus{}, err
	}
	return c.node.DecentralizedStatus(), nil
}

// P2PRecoveryExport exports an encrypted owner recovery JSON bundle. It works
// both while the VPN is running and offline from persisted admin key material.
func (c *Controller) P2PRecoveryExport(passphrase string) (json.RawMessage, error) {
	if passphrase == "" {
		return nil, errors.New("passphrase is required")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.node != nil {
		blob, err := c.node.ExportDecentralizedRecovery(passphrase)
		if err != nil {
			return nil, err
		}
		return json.RawMessage(blob), nil
	}
	d, _, err := c.readDecentralizedStateLocked()
	if err != nil {
		return nil, err
	}
	if d != nil && d.IsAdmin && len(d.OwnerPrivKey) == ed25519.PrivateKeySize && len(d.RendezvousKey) == gossip.RendezvousKeySize {
		blob, err := gossip.ExportRecovery(ed25519.PrivateKey(d.OwnerPrivKey), d.RendezvousKey, passphrase)
		if err != nil {
			return nil, err
		}
		return json.RawMessage(blob), nil
	}
	return nil, errors.New("decentralized admin keys are not available on this node")
}

// P2PRecoveryImport decrypts an owner recovery bundle and promotes this node
// to admin of the recovered decentralized mesh, either live or offline.
func (c *Controller) P2PRecoveryImport(ctx context.Context, req client.DecentralizedRecoveryImportRequest) (client.DecentralizedStatus, error) {
	if err := ctx.Err(); err != nil {
		return client.DecentralizedStatus{}, err
	}
	if req.Passphrase == "" {
		return client.DecentralizedStatus{}, errors.New("passphrase is required")
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.node != nil {
		c.clearPendingInviteLocked()
		return c.node.ImportDecentralizedRecovery(ctx, req)
	}

	ownerPriv, rvKey, err := gossip.ImportRecovery(req.Recovery, req.Passphrase)
	if err != nil {
		return client.DecentralizedStatus{}, err
	}
	defer clear(ownerPriv)

	stMgr, err := state.LoadOrCreate(c.statePath)
	if err != nil {
		return client.DecentralizedStatus{}, err
	}
	cur := stMgr.Get()
	hostname := strings.TrimSpace(req.Hostname)
	if hostname == "" {
		hostname = cur.Hostname
	}
	relays := normalizeP2PStrings(req.Relays)
	autoIPv6 := req.AutoIPv6
	ownerPub := ownerPriv.Public().(ed25519.PublicKey)

	nextVer := req.MinVersion
	if nextVer < 2 {
		nextVer = 2
	}

	var existingPolicy *owner.Policy
	if cur.Decentralized != nil && bytes.Equal(cur.Decentralized.OwnerPubKey, ownerPub) {
		if len(relays) == 0 && len(cur.Decentralized.Relays) > 0 {
			relays = slices.Clone(cur.Decentralized.Relays)
		}
		autoIPv6 = autoIPv6 || cur.Decentralized.AutoIPv6
		if cur.Decentralized.Policy != nil {
			p := *cur.Decentralized.Policy
			existingPolicy = &p
		}
		if cur.Decentralized.Authorization != nil && len(cur.Decentralized.Authorization.Payload) > 0 {
			trust := owner.NewTrust(ownerPub, 1)
			if existingPolicy != nil && existingPolicy.Overlay != (types.Overlay{}) {
				trust.Overlay = existingPolicy.Overlay
			}
			if v, vErr := owner.Verify(trust, *cur.Decentralized.Authorization); vErr == nil {
				if v.Checkpoint.Version+1 > nextVer {
					nextVer = v.Checkpoint.Version + 1
				}
				if existingPolicy == nil {
					p := offlinePolicyFromSnapshot(v.Snapshot, autoIPv6)
					existingPolicy = &p
				}
			}
		}
	}

	admin, err := gossip.RecoverAdmin(ownerPriv, rvKey, cur.NodeKey.Public(), hostname, autoIPv6, existingPolicy, nextVer, time.Now().UTC())
	if err != nil {
		return client.DecentralizedStatus{}, err
	}
	env, _ := admin.CurrentAuthorization()
	policy := admin.Policy()
	persistedPriv := admin.OwnerPrivateKey()
	defer clear(persistedPriv)
	persistedPub := persistedPriv.Public().(ed25519.PublicKey)
	persistedRV := admin.RendezvousKey()

	if err := stMgr.Update(func(s *state.ConfigState) {
		s.Hostname = hostname
		s.WantRunning = true
		s.Decentralized = &state.DecentralizedState{
			Enabled:       true,
			IsAdmin:       true,
			OwnerPubKey:   bytes.Clone(persistedPub),
			OwnerPrivKey:  bytes.Clone(persistedPriv),
			RendezvousKey: bytes.Clone(persistedRV),
			Policy:        &policy,
			Authorization: &env,
			Relays:        slices.Clone(relays),
			AutoIPv6:      policy.AutoIPv6,
		}
	}); err != nil {
		return client.DecentralizedStatus{}, fmt.Errorf("persist recovered decentralized state: %w", err)
	}
	c.clearPendingInviteLocked()
	return offlineDecentralizedStatus(stMgr.Get().Decentralized), nil
}

func (c *Controller) readDecentralizedStateLocked() (*state.DecentralizedState, bool, error) {
	raw, err := os.ReadFile(c.statePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, false, nil
	}
	var st state.ConfigState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, false, err
	}
	return st.Decentralized, st.WantRunning, nil
}

func offlineDecentralizedStatus(d *state.DecentralizedState) client.DecentralizedStatus {
	if d == nil || !d.Enabled {
		return client.DecentralizedStatus{}
	}
	var netID string
	var policyVer uint64
	if len(d.OwnerPubKey) == ed25519.PublicKeySize {
		trust := owner.NewTrust(ed25519.PublicKey(d.OwnerPubKey), 1)
		netID = trust.NetworkID()
		if d.Policy != nil && d.Policy.Overlay != (types.Overlay{}) {
			trust.Overlay = d.Policy.Overlay
		}
		if d.Authorization != nil && len(d.Authorization.Payload) > 0 {
			if v, err := owner.Verify(trust, *d.Authorization); err == nil {
				policyVer = v.Checkpoint.Version
			}
		}
	}
	return client.DecentralizedStatus{
		Enabled:         true,
		IsAdmin:         d.IsAdmin,
		NetworkID:       netID,
		PolicyVersion:   policyVer,
		PendingApproval: !d.IsAdmin && (d.Authorization == nil || len(d.Authorization.Payload) == 0),
		Relays:          slices.Clone(d.Relays),
	}
}

func (c *Controller) savePendingInviteLocked(req client.DecentralizedJoinRequest) error {
	raw, err := json.Marshal(req)
	if err != nil {
		return err
	}
	return secfile.WritePrivate(c.pendingInvitePath, raw)
}

func (c *Controller) loadPendingInviteLocked(expectedOwnerPub []byte) (client.DecentralizedJoinRequest, bool) {
	var req client.DecentralizedJoinRequest
	if owner.ReadJSON(c.pendingInvitePath, 32*1024, &req) != nil {
		return client.DecentralizedJoinRequest{}, false
	}
	inv, err := gossip.DecodeInvite(req.Invite, time.Now().UTC())
	if err != nil {
		c.clearPendingInviteLocked()
		return client.DecentralizedJoinRequest{}, false
	}
	if len(expectedOwnerPub) == ed25519.PublicKeySize && !bytes.Equal(inv.OwnerPubKey, expectedOwnerPub) {
		c.clearPendingInviteLocked()
		return client.DecentralizedJoinRequest{}, false
	}
	return req, true
}

func (c *Controller) clearPendingInviteLocked() {
	if c.pendingInvitePath != "" {
		_ = os.Remove(c.pendingInvitePath)
	}
}

func normalizeP2PStrings(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, s := range in {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func offlinePolicyFromSnapshot(snap owner.Snapshot, autoIPv6 bool) owner.Policy {
	hasIPv6 := autoIPv6
	members := make([]owner.Member, len(snap.Members))
	for i, m := range snap.Members {
		mc := m
		mc.Routes = slices.Clone(m.Routes)
		mc.Tags = slices.Clone(m.Tags)
		if m.IPv6.IsValid() {
			hasIPv6 = true
		}
		members[i] = mc
	}
	dns := snap.DNS
	dns.Nameservers = slices.Clone(snap.DNS.Nameservers)
	return owner.Policy{
		Members:     members,
		ACL:         types.ACLPolicy{ACLs: []types.ACLGrantEntry{}},
		DNS:         dns,
		Overlay:     snap.Overlay,
		AutoIPv6:    hasIPv6,
		STUNAddr:    snap.STUNAddr,
		STUNAltAddr: snap.STUNAltAddr,
	}
}
