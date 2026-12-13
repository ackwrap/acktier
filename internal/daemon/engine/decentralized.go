package engine

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/gossip"
	"github.com/ackwrap/acktier/internal/daemon/nat"
	"github.com/ackwrap/acktier/internal/daemon/rendezvous"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	decentralizedAnnounceInterval = 30 * time.Second
	decentralizedJoinRetryEvery   = 1500 * time.Millisecond
	decentralizedGossipInterval   = 10 * time.Second
	decentralizedPeerTTL          = 2 * time.Minute
	decentralizedStage2Delay      = 300 * time.Millisecond
	decentralizedPunchCooldown    = 1500 * time.Millisecond
	decentralizedDefaultInviteTTL = 15 * time.Minute
)

// DecentralizedInitRequest configures a new zero-Center decentralized mesh network.
type DecentralizedInitRequest struct {
	Hostname string   `json:"hostname,omitempty"`
	AutoIPv6 bool     `json:"autoIpv6,omitempty"`
	Relays   []string `json:"relays,omitempty"`
}

// DecentralizedJoinRequest joins an existing decentralized mesh using an invite URI.
type DecentralizedJoinRequest struct {
	Invite   string `json:"invite"`
	Hostname string `json:"hostname,omitempty"`
}

// DecentralizedRecoveryImportRequest restores decentralized network admin control
// from an encrypted owner-recovery.json bundle.
type DecentralizedRecoveryImportRequest struct {
	Recovery   []byte   `json:"recovery"` // Raw owner-recovery.json bytes (or base64 JSON)
	Passphrase string   `json:"passphrase"`
	Hostname   string   `json:"hostname,omitempty"`
	AutoIPv6   bool     `json:"autoIpv6,omitempty"`
	Relays     []string `json:"relays,omitempty"`
	MinVersion uint64   `json:"minVersion,omitempty"` // Optional floor version (defaults to >= 2 if 0 so restored admin supersedes v1)
}

// DecentralizedStatus summarizes decentralized mesh state for LocalAPI/CLI/UI.
type DecentralizedStatus struct {
	Enabled         bool                 `json:"enabled"`
	IsAdmin         bool                 `json:"isAdmin"`
	NetworkID       string               `json:"networkId,omitempty"`
	PolicyVersion   uint64               `json:"policyVersion,omitempty"`
	PendingApproval bool                 `json:"pendingApproval,omitempty"`
	PendingJoins    []gossip.PendingJoin `json:"pendingJoins,omitempty"`
	Relays          []string             `json:"relays,omitempty"`
}

// DecentralizedPolicySnapshot exposes the current human-editable owner policy
// and signed version metadata on an active decentralized admin node.
type DecentralizedPolicySnapshot struct {
	NetworkID string          `json:"networkId"`
	Version   uint64          `json:"version"`
	ExpiresAt time.Time       `json:"expiresAt"`
	Policy    json.RawMessage `json:"policy"`
}

type decentralizedPeerHint struct {
	endpoints   []types.Endpoint
	natKind     nat.Kind
	portStep    int16
	canRelay    bool
	sourceRoute bool
	links       []rendezvous.LinkHint
	lastSeen    time.Time
}

// decentralizedRuntime holds active zero-Center session state.
// Lock discipline: rt.mu is always a leaf lock; NEVER acquire e.sessionMu,
// e.mu, stateMgr, or perform network I/O while holding rt.mu.
type decentralizedRuntime struct {
	mu            sync.RWMutex
	isAdmin       bool
	networkID     string
	ownerPubKey   ed25519.PublicKey
	rendezvousKey []byte
	relays        []string
	adminNodeKey  types.PublicKey
	adminHints    []types.Endpoint
	joinCode      string
	hostname      string

	admin        *gossip.LocalAdmin
	syncer       *gossip.PolicySyncer
	provider     rendezvous.Provider
	reassembler  *protocol.SnapshotReassembler
	peerHints    map[types.PublicKey]*decentralizedPeerHint
	pendingHints map[types.PublicKey][]types.Endpoint
	lastPunchAt  map[types.PublicKey]time.Time
	hasApplied   bool
	ctx          context.Context
	cancel       context.CancelFunc
}

func (rt *decentralizedRuntime) hasPolicy() bool {
	if rt == nil {
		return false
	}
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	return rt.hasApplied
}

func (rt *decentralizedRuntime) setHasApplied(v bool) {
	rt.mu.Lock()
	rt.hasApplied = v
	rt.mu.Unlock()
}

func (rt *decentralizedRuntime) recordPeerHint(key types.PublicKey, eps []types.Endpoint, kind nat.Kind, portStep int16, canRelay bool, now time.Time) bool {
	if key.IsZero() {
		return false
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	h, ok := rt.peerHints[key]
	if !ok {
		h = &decentralizedPeerHint{}
		rt.peerHints[key] = h
	}
	changed := !ok
	if len(eps) > 0 {
		merged := mergeEndpoints(h.endpoints, eps)
		if !slices.Equal(merged, h.endpoints) {
			h.endpoints = merged
			changed = true
		}
	}
	if kind != nat.KindUnknown && h.natKind != kind {
		h.natKind = kind
		changed = true
	}
	if portStep != 0 {
		h.portStep = portStep
	}
	if h.canRelay != canRelay {
		h.canRelay = canRelay
		changed = true
	}
	h.lastSeen = now
	return changed
}

func (rt *decentralizedRuntime) snapshotPeerHints(now time.Time) (map[types.PublicKey][]types.Endpoint, map[types.PublicKey]bool, map[types.PublicKey]decentralizedPeerHint) {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	eps := make(map[types.PublicKey][]types.Endpoint, len(rt.peerHints))
	online := make(map[types.PublicKey]bool, len(rt.peerHints))
	meta := make(map[types.PublicKey]decentralizedPeerHint, len(rt.peerHints))
	for k, h := range rt.peerHints {
		cp := *h
		cp.endpoints = slices.Clone(h.endpoints)
		if len(cp.endpoints) > 0 {
			eps[k] = cp.endpoints
		}
		if !h.lastSeen.IsZero() && now.Sub(h.lastSeen) <= decentralizedPeerTTL {
			online[k] = true
		}
		meta[k] = cp
	}
	return eps, online, meta
}

func (rt *decentralizedRuntime) peerHintEndpoints(key types.PublicKey) []types.Endpoint {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	if h, ok := rt.peerHints[key]; ok {
		return slices.Clone(h.endpoints)
	}
	return nil
}

func (rt *decentralizedRuntime) peerNATKind(key types.PublicKey) nat.Kind {
	if rt == nil {
		return nat.KindUnknown
	}
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	if h, ok := rt.peerHints[key]; ok {
		return h.natKind
	}
	return nat.KindUnknown
}

func (rt *decentralizedRuntime) allowPunch(key types.PublicKey, now time.Time) bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if last, ok := rt.lastPunchAt[key]; ok && now.Sub(last) < decentralizedPunchCooldown {
		return false
	}
	rt.lastPunchAt[key] = now
	return true
}

// InitDecentralized initializes a fresh zero-Center decentralized mesh on this node as admin.
func (e *Engine) InitDecentralized(ctx context.Context, req DecentralizedInitRequest) (DecentralizedStatus, error) {
	if err := ctx.Err(); err != nil {
		return DecentralizedStatus{}, err
	}
	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	select {
	case <-e.closedCh:
		return DecentralizedStatus{}, net.ErrClosed
	default:
	}

	e.sessionEpoch++
	cur := e.stateMgr.Get()
	hostname := strings.TrimSpace(req.Hostname)
	if hostname == "" {
		hostname = cur.Hostname
	}
	relays := normalizeStrings(req.Relays)

	admin, err := gossip.CreateNetwork(cur.NodeKey.Public(), hostname, req.AutoIPv6, e.now())
	if err != nil {
		return DecentralizedStatus{}, err
	}
	env, _ := admin.CurrentAuthorization()
	policy := admin.Policy()
	priv := admin.OwnerPrivateKey()
	pub := priv.Public().(ed25519.PublicKey)
	rvKey := admin.RendezvousKey()

	persist := func(s *state.ConfigState) {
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
	}

	if err := e.startDecentralizedSessionLocked(decentralizedStartParams{
		startCtx: ctx, persist: persist,
		isAdmin:       true,
		admin:         admin,
		ownerPubKey:   pub,
		rendezvousKey: rvKey,
		relays:        relays,
		hostname:      hostname,
		initialAuth:   &env,
	}); err != nil {
		return DecentralizedStatus{}, err
	}
	return e.DecentralizedStatus(), nil
}

// CreateDecentralizedInvite generates a signed acktier-p2p://v1/... invite URI on the admin node.
func (e *Engine) CreateDecentralizedInvite(ttl time.Duration, autoApprove bool) (string, gossip.Invite, error) {
	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	rt := e.decentralized.Load()
	if rt == nil || !rt.isAdmin || rt.admin == nil {
		return "", gossip.Invite{}, errors.New("node is not the admin of an active decentralized network")
	}
	if ttl == 0 {
		ttl = decentralizedDefaultInviteTTL
	}
	sortedEps := SortCandidatesIPv6First(e.collectLocalEndpoints())
	hints := formatAdminHints(sortedEps)
	rt.mu.RLock()
	relays := slices.Clone(rt.relays)
	rt.mu.RUnlock()

	admin := rt.admin.Fork()
	inv, uri, err := admin.CreateInvite(ttl, autoApprove, hints, relays, e.now())
	if err != nil {
		return "", gossip.Invite{}, err
	}
	if err := e.commitAdminLocked(rt, admin); err != nil {
		return "", gossip.Invite{}, err
	}
	return uri, inv, nil
}

// JoinDecentralized joins an existing decentralized mesh from an acktier-p2p://v1/... invite URI.
func (e *Engine) JoinDecentralized(ctx context.Context, req DecentralizedJoinRequest) (DecentralizedStatus, error) {
	if err := ctx.Err(); err != nil {
		return DecentralizedStatus{}, err
	}
	inv, err := gossip.DecodeInvite(req.Invite, e.now())
	if err != nil {
		return DecentralizedStatus{}, err
	}

	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	select {
	case <-e.closedCh:
		return DecentralizedStatus{}, net.ErrClosed
	default:
	}

	e.sessionEpoch++
	cur := e.stateMgr.Get()
	hostname := strings.TrimSpace(req.Hostname)
	if hostname == "" {
		hostname = cur.Hostname
	}
	relays := normalizeStrings(inv.Relays)

	persist := func(s *state.ConfigState) {
		s.Hostname = hostname
		s.WantRunning = true
		s.Decentralized = &state.DecentralizedState{
			Enabled:       true,
			IsAdmin:       false,
			OwnerPubKey:   bytes.Clone(inv.OwnerPubKey),
			RendezvousKey: bytes.Clone(inv.RendezvousKey),
			PendingInvite: req.Invite,
			Relays:        slices.Clone(relays),
		}
	}

	adminKey, _ := types.ParsePublicKey(inv.AdminNodeKey) // Validated by DecodeInvite.
	adminHints := parseAdminHints(inv.AdminHints)

	if err := e.startDecentralizedSessionLocked(decentralizedStartParams{
		startCtx: ctx, persist: persist,
		isAdmin:       false,
		ownerPubKey:   ed25519.PublicKey(bytes.Clone(inv.OwnerPubKey)),
		rendezvousKey: bytes.Clone(inv.RendezvousKey),
		relays:        relays,
		adminNodeKey:  adminKey,
		adminHints:    adminHints,
		joinCode:      inv.JoinCode,
		hostname:      hostname,
	}); err != nil {
		return DecentralizedStatus{}, err
	}
	return e.DecentralizedStatus(), nil
}

// ApproveDecentralizedJoin approves a pending peer on the admin node, persists and
// applies the new signed policy, and delivers it to both the new peer and existing peers.
func (e *Engine) ApproveDecentralizedJoin(nodeKey types.PublicKey) error {
	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	rt := e.decentralized.Load()
	if rt == nil || !rt.isAdmin || rt.admin == nil {
		return errors.New("node is not the admin of an active decentralized network")
	}
	admin := rt.admin.Fork()
	env, err := admin.ApprovePending(nodeKey, e.now())
	if err != nil {
		return err
	}
	if err := e.commitAdminLocked(rt, admin); err != nil {
		return err
	}
	rt.mu.Lock()
	peerEps := slices.Clone(rt.pendingHints[nodeKey])
	delete(rt.pendingHints, nodeKey)
	rt.mu.Unlock()

	return e.onAdminPolicyUpdated(rt, env, nodeKey, peerEps, true)
}

// RevokeDecentralizedMember removes nodeKey from the decentralized mesh policy,
// applies the updated NetMap locally, and broadcasts the new signed policy to peers.
func (e *Engine) RevokeDecentralizedMember(nodeKey types.PublicKey) error {
	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	rt := e.decentralized.Load()
	if rt == nil || !rt.isAdmin || rt.admin == nil {
		return errors.New("node is not the admin of an active decentralized network")
	}
	revokedEps := mergeEndpoints(rt.peerHintEndpoints(nodeKey), e.selector.AllCandidates(nodeKey))
	sendMesh := e.policyMeshSender(rt, nodeKey, returnRoute{})
	admin := rt.admin.Fork()
	env, err := admin.RevokeMember(nodeKey, e.now())
	if err != nil {
		return err
	}
	if err := e.commitAdminLocked(rt, admin); err != nil {
		return err
	}
	if err := e.onAdminPolicyUpdated(rt, env, types.PublicKey{}, nil, false); err != nil {
		return err
	}
	go e.sendPolicySnapshot(rt, env, nodeKey, revokedEps, sendMesh)
	return nil
}

// DecentralizedPolicy returns the active owner policy JSON and checkpoint
// metadata when this node is the admin of an active decentralized network.
func (e *Engine) DecentralizedPolicy() (*DecentralizedPolicySnapshot, error) {
	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	rt := e.decentralized.Load()
	if rt == nil || !rt.isAdmin || rt.admin == nil {
		return nil, errors.New("node is not the admin of an active decentralized network")
	}
	policy := rt.admin.Policy()
	raw, err := json.Marshal(policy)
	if err != nil {
		return nil, err
	}
	_, verified := rt.admin.CurrentAuthorization()
	var version uint64
	var expiresAt time.Time
	if verified != nil {
		version = verified.Checkpoint.Version
		expiresAt = verified.Snapshot.ExpiresAt
	}
	return &DecentralizedPolicySnapshot{
		NetworkID: rt.networkID,
		Version:   version,
		ExpiresAt: expiresAt,
		Policy:    raw,
	}, nil
}

// ErrDecentralizedPolicyConflict means the draft no longer matches the active network or version.
var ErrDecentralizedPolicyConflict = errors.New("decentralized policy changed; reload the active network policy")

// PublishDecentralizedPolicy signs and publishes a full policy only if its base
// snapshot still matches the active admin network.
func (e *Engine) PublishDecentralizedPolicy(rawPolicy []byte, expectedNetworkID string, expectedVersion uint64) (DecentralizedStatus, error) {
	trimmed := bytes.TrimSpace(rawPolicy)
	if len(trimmed) == 0 {
		return DecentralizedStatus{}, errors.New("policy JSON is required")
	}
	var updated owner.Policy
	if err := owner.DecodeJSON(bytes.NewReader(trimmed), &updated); err != nil {
		return DecentralizedStatus{}, fmt.Errorf("decode decentralized policy: %w", err)
	}

	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	rt := e.decentralized.Load()
	if rt == nil || !rt.isAdmin || rt.admin == nil {
		return DecentralizedStatus{}, errors.New("node is not the admin of an active decentralized network")
	}

	// Join approvals, revocations and network switches share this session lock.
	_, current := rt.admin.CurrentAuthorization()
	if expectedNetworkID != rt.networkID || current == nil || expectedVersion != current.Checkpoint.Version {
		return DecentralizedStatus{}, ErrDecentralizedPolicyConflict
	}

	selfKey := e.stateMgr.Get().NodeKey.Public()
	admin := rt.admin.Fork()
	env, removed, err := admin.UpdatePolicy(updated, selfKey, e.now())
	if err != nil {
		return DecentralizedStatus{}, err
	}
	type revokedTarget struct {
		key  types.PublicKey
		eps  []types.Endpoint
		send func([]byte)
	}
	targets := make([]revokedTarget, 0, len(removed))
	for _, key := range removed {
		targets = append(targets, revokedTarget{
			key:  key,
			eps:  mergeEndpoints(rt.peerHintEndpoints(key), e.selector.AllCandidates(key)),
			send: e.policyMeshSender(rt, key, returnRoute{}),
		})
	}
	if err := e.commitAdminLocked(rt, admin); err != nil {
		return DecentralizedStatus{}, err
	}
	if err := e.onAdminPolicyUpdated(rt, env, types.PublicKey{}, nil, false); err != nil {
		return DecentralizedStatus{}, err
	}
	for _, target := range targets {
		t := target
		go e.sendPolicySnapshot(rt, env, t.key, t.eps, t.send)
	}
	return e.DecentralizedStatus(), nil
}

// ExportDecentralizedRecovery exports an Argon2id + AES-256-GCM encrypted backup
// of the owner signing key and rendezvous key.
func (e *Engine) ExportDecentralizedRecovery(passphrase string) ([]byte, error) {
	st := e.stateMgr.Get().Decentralized
	if st != nil && st.IsAdmin && len(st.OwnerPrivKey) == ed25519.PrivateKeySize && len(st.RendezvousKey) == gossip.RendezvousKeySize {
		return gossip.ExportRecovery(ed25519.PrivateKey(st.OwnerPrivKey), st.RendezvousKey, passphrase)
	}
	return nil, errors.New("decentralized admin keys are not available on this node")
}

// ImportDecentralizedRecovery decrypts an owner-recovery.json bundle, promotes
// this node to admin of the recovered decentralized mesh, signs a superseding
// policy version, persists state, and starts the decentralized session.
func (e *Engine) ImportDecentralizedRecovery(ctx context.Context, req DecentralizedRecoveryImportRequest) (DecentralizedStatus, error) {
	if err := ctx.Err(); err != nil {
		return DecentralizedStatus{}, err
	}
	ownerPriv, rvKey, err := gossip.ImportRecovery(req.Recovery, req.Passphrase)
	if err != nil {
		return DecentralizedStatus{}, err
	}
	defer clear(ownerPriv)

	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	select {
	case <-e.closedCh:
		return DecentralizedStatus{}, net.ErrClosed
	default:
	}

	e.sessionEpoch++
	cur := e.stateMgr.Get()
	hostname := strings.TrimSpace(req.Hostname)
	if hostname == "" {
		hostname = cur.Hostname
	}
	relays := normalizeStrings(req.Relays)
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

		var existingVerified *owner.Verified
		if rt := e.decentralized.Load(); rt != nil && bytes.Equal(rt.ownerPubKey, ownerPub) && rt.syncer != nil {
			if _, v, ok := rt.syncer.Current(); ok && v != nil {
				existingVerified = v
			}
		}
		if existingVerified == nil && cur.Decentralized.Authorization != nil && len(cur.Decentralized.Authorization.Payload) > 0 {
			trust := owner.NewTrust(ownerPub, 1)
			if existingPolicy != nil && existingPolicy.Overlay != (types.Overlay{}) {
				trust.Overlay = existingPolicy.Overlay
			}
			if v, vErr := owner.Verify(trust, *cur.Decentralized.Authorization); vErr == nil {
				existingVerified = v
			}
		}
		if existingVerified != nil {
			if existingVerified.Checkpoint.Version+1 > nextVer {
				nextVer = existingVerified.Checkpoint.Version + 1
			}
			if existingPolicy == nil {
				p := policyFromSnapshot(existingVerified.Snapshot, autoIPv6)
				existingPolicy = &p
			}
		}
	}

	admin, err := gossip.RecoverAdmin(ownerPriv, rvKey, cur.NodeKey.Public(), hostname, autoIPv6, existingPolicy, nextVer, e.now())
	if err != nil {
		return DecentralizedStatus{}, err
	}
	env, _ := admin.CurrentAuthorization()
	policy := admin.Policy()
	persistedPriv := admin.OwnerPrivateKey()
	persistedPub := persistedPriv.Public().(ed25519.PublicKey)
	persistedRV := admin.RendezvousKey()

	persist := func(s *state.ConfigState) {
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
	}

	if err := e.startDecentralizedSessionLocked(decentralizedStartParams{
		startCtx: ctx, persist: persist,
		isAdmin:       true,
		admin:         admin,
		ownerPubKey:   persistedPub,
		rendezvousKey: persistedRV,
		relays:        relays,
		hostname:      hostname,
		initialAuth:   &env,
	}); err != nil {
		return DecentralizedStatus{}, err
	}
	return e.DecentralizedStatus(), nil
}

func policyFromSnapshot(snap owner.Snapshot, autoIPv6 bool) owner.Policy {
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

// DecentralizedStatus returns the current decentralized network status.
func (e *Engine) DecentralizedStatus() DecentralizedStatus {
	rt := e.decentralized.Load()
	if rt != nil {
		rt.mu.RLock()
		isAdmin := rt.isAdmin
		netID := rt.networkID
		hasApplied := rt.hasApplied
		relays := slices.Clone(rt.relays)
		admin := rt.admin
		syncer := rt.syncer
		rt.mu.RUnlock()

		var policyVer uint64
		if syncer != nil {
			policyVer = syncer.Digest().Version
		}
		var pending []gossip.PendingJoin
		if isAdmin && admin != nil {
			pending = admin.PendingJoins()
		}
		return DecentralizedStatus{
			Enabled:         true,
			IsAdmin:         isAdmin,
			NetworkID:       netID,
			PolicyVersion:   policyVer,
			PendingApproval: !isAdmin && !hasApplied,
			PendingJoins:    pending,
			Relays:          relays,
		}
	}

	st := e.stateMgr.Get().Decentralized
	if st == nil || !st.Enabled {
		return DecentralizedStatus{}
	}
	var netID string
	if len(st.OwnerPubKey) == ed25519.PublicKeySize {
		netID = owner.NewTrust(ed25519.PublicKey(st.OwnerPubKey), 1).NetworkID()
	}
	return DecentralizedStatus{
		Enabled:   true,
		IsAdmin:   st.IsAdmin,
		NetworkID: netID,
		Relays:    slices.Clone(st.Relays),
	}
}

// ResumeDecentralizedIfConfigured resumes a persisted zero-Center decentralized
// network on daemon restart without contacting any Center server.
func (e *Engine) ResumeDecentralizedIfConfigured(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	cur := e.stateMgr.Get()
	d := cur.Decentralized
	if d == nil || !d.Enabled || !cur.WantRunning {
		return nil
	}
	select {
	case <-e.closedCh:
		return net.ErrClosed
	default:
	}

	e.sessionEpoch++
	if d.IsAdmin {
		if d.Policy == nil || d.Authorization == nil {
			return errors.New("persisted decentralized admin state is missing policy or authorization")
		}
		admin, err := gossip.LoadAdmin(ed25519.PrivateKey(d.OwnerPrivKey), d.RendezvousKey, *d.Policy, *d.Authorization)
		if err != nil {
			return fmt.Errorf("load persisted decentralized admin: %w", err)
		}
		admin.RestoreAdmissions(cur.NodeKey.Public(), d.Admissions)
		env, _ := admin.CurrentAuthorization()
		pub := admin.OwnerPrivateKey().Public().(ed25519.PublicKey)
		return e.startDecentralizedSessionLocked(decentralizedStartParams{
			startCtx:      ctx,
			isAdmin:       true,
			admin:         admin,
			ownerPubKey:   pub,
			rendezvousKey: admin.RendezvousKey(),
			relays:        slices.Clone(d.Relays),
			hostname:      cur.Hostname,
			initialAuth:   &env,
		})
	}

	if len(d.OwnerPubKey) != ed25519.PublicKeySize || len(d.RendezvousKey) != gossip.RendezvousKeySize {
		return errors.New("persisted decentralized member state is missing owner or rendezvous key")
	}
	var invite gossip.Invite
	if d.Authorization == nil {
		var err error
		invite, err = gossip.DecodeInvite(d.PendingInvite, e.now())
		if err != nil || !bytes.Equal(invite.OwnerPubKey, d.OwnerPubKey) || !bytes.Equal(invite.RendezvousKey, d.RendezvousKey) {
			return errors.New("pending invite is missing, invalid or expired; join with a new invite")
		}
	}
	adminKey, _ := types.ParsePublicKey(invite.AdminNodeKey)
	return e.startDecentralizedSessionLocked(decentralizedStartParams{
		startCtx:      ctx,
		isAdmin:       false,
		joinCode:      invite.JoinCode,
		adminNodeKey:  adminKey,
		adminHints:    parseAdminHints(invite.AdminHints),
		ownerPubKey:   ed25519.PublicKey(bytes.Clone(d.OwnerPubKey)),
		rendezvousKey: bytes.Clone(d.RendezvousKey),
		relays:        slices.Clone(d.Relays),
		hostname:      cur.Hostname,
		initialAuth:   d.Authorization,
	})
}

type decentralizedStartParams struct {
	startCtx      context.Context
	persist       func(*state.ConfigState)
	isAdmin       bool
	admin         *gossip.LocalAdmin
	ownerPubKey   ed25519.PublicKey
	rendezvousKey []byte
	relays        []string
	adminNodeKey  types.PublicKey
	adminHints    []types.Endpoint
	joinCode      string
	hostname      string
	initialAuth   *types.OwnerAuthorization
}

func (e *Engine) startDecentralizedSessionLocked(p decentralizedStartParams) error {
	trust := owner.NewTrust(p.ownerPubKey, 1)
	if p.admin != nil {
		trust = p.admin.Trust()
	}
	syncer := gossip.NewPolicySyncer(trust)

	hasInitial := false
	if p.initialAuth != nil && len(p.initialAuth.Payload) > 0 {
		if _, _, err := syncer.Apply(*p.initialAuth, e.now()); err != nil {
			return fmt.Errorf("apply initial decentralized policy: %w", err)
		}
		hasInitial = true
	}

	provider, err := e.newRendezvousProvider(p.rendezvousKey, p.relays)
	if err != nil {
		return fmt.Errorf("create rendezvous provider: %w", err)
	}

	runCtx, cancel := context.WithCancel(context.Background())
	rt := &decentralizedRuntime{
		isAdmin:       p.isAdmin,
		networkID:     trust.NetworkID(),
		ownerPubKey:   bytes.Clone(p.ownerPubKey),
		rendezvousKey: bytes.Clone(p.rendezvousKey),
		relays:        slices.Clone(p.relays),
		adminNodeKey:  p.adminNodeKey,
		adminHints:    slices.Clone(p.adminHints),
		joinCode:      p.joinCode,
		hostname:      p.hostname,
		admin:         p.admin,
		syncer:        syncer,
		provider:      provider,
		reassembler:   protocol.NewSnapshotReassembler(32, 30*time.Second),
		peerHints:     make(map[types.PublicKey]*decentralizedPeerHint),
		pendingHints:  make(map[types.PublicKey][]types.Endpoint),
		lastPunchAt:   make(map[types.PublicKey]time.Time),
		hasApplied:    hasInitial,
		ctx:           runCtx,
		cancel:        cancel,
	}

	if !p.adminNodeKey.IsZero() && len(p.adminHints) > 0 {
		rt.recordPeerHint(p.adminNodeKey, p.adminHints, nat.KindUnknown, 0, false, e.now())
	}

	provider.Subscribe(func(b rendezvous.Beacon) {
		if e.decentralized.Load() == rt {
			e.handleDecentralizedBeacon(rt, b)
		}
	})

	// The request controls setup, not the lifetime of a successful session.
	stopCancellation := func() bool { return true }
	if p.startCtx != nil {
		stopCancellation = context.AfterFunc(p.startCtx, cancel)
	}
	err = provider.Start(runCtx)
	stopCancellation()
	if err == nil && p.startCtx != nil {
		err = p.startCtx.Err()
	}
	if err == nil && p.persist != nil {
		err = e.stateMgr.Update(p.persist)
	}
	if err != nil {
		cancel()
		_ = provider.Close()
		return fmt.Errorf("prepare decentralized session: %w", err)
	}
	e.stopSessionLocked()
	e.selector.SetAllowLoopback(e.hasLoopbackPeerTransport())
	e.selector.RefreshPeerNetworks(e.tunDev.Name(), e.underlay)
	e.controlCtx = runCtx
	e.ownerTrust = &trust
	e.ownerNetworkID = trust.NetworkID()
	e.mu.Lock()
	e.running = true
	e.runCancel = cancel
	e.mu.Unlock()
	e.decentralized.Store(rt)

	if hasInitial {
		if err := e.applyDecentralizedNetMapLocked(rt); err != nil {
			e.stopSessionLocked()
			return err
		}
	}

	if e.enableLANDiscovery {
		e.startLANDiscoveryLocked(runCtx, e.cryptoMgr.LocalPublicKey())
	}
	go e.watchControlLease(runCtx)
	go e.watchExitReachability(runCtx)
	go e.decentralizedLoop(runCtx, rt)

	if hasInitial {
		go e.publishDecentralizedBeacon(rt, rendezvous.BeaconAnnounce, types.PublicKey{}, "")
	} else {
		go e.sendInitialJoinBootstrap(rt)
	}
	return nil
}

func (e *Engine) stopDecentralizedLocked() {
	rt := e.decentralized.Swap(nil)
	if rt == nil {
		return
	}
	if rt.cancel != nil {
		rt.cancel()
	}
	if rt.provider != nil {
		_ = rt.provider.Close()
	}
	if rt.reassembler != nil {
		rt.reassembler.Reset()
	}
	if saved := e.stateMgr.Get().Owner; saved != nil {
		e.ownerTrust = &saved.Trust
		e.ownerNetworkID = saved.Trust.NetworkID()
	} else {
		e.ownerTrust = nil
		e.ownerNetworkID = ""
	}
}

func (e *Engine) isDecentralizedActive() bool {
	return e.decentralized.Load() != nil
}

func (e *Engine) isDecentralizedJoining() bool {
	rt := e.decentralized.Load()
	return rt != nil && !rt.hasPolicy()
}

func (e *Engine) newRendezvousProvider(rvKey []byte, relays []string) (rendezvous.Provider, error) {
	if e.rendezvousFactory != nil {
		return e.rendezvousFactory(rvKey, relays)
	}
	return rendezvous.NewMQTTPoolProvider(rendezvous.PoolConfig{
		RendezvousKey: rvKey,
		Brokers:       relays,
		DialFunc:      e.directControlDial,
		Now:           e.now,
	})
}

func (e *Engine) hasLoopbackPeerTransport() bool {
	for _, proto := range types.PeerTransports() {
		if drv := e.hub.Driver(proto); drv != nil && isLoopbackHostPort(drv.LocalAddr()) {
			return true
		}
	}
	return false
}

// applyDecentralizedNetMapLocked builds and installs the active NetMap from rt.syncer.
// Caller MUST hold e.sessionMu.
func (e *Engine) applyDecentralizedNetMapLocked(rt *decentralizedRuntime) error {
	_, verified, ok := rt.syncer.Current()
	if !ok || verified == nil {
		return errors.New("no verified decentralized policy")
	}
	selfPub := e.cryptoMgr.LocalPublicKey()
	if !verified.Contains(selfPub) {
		e.suspendAuthorizationLocked()
		return nil
	}

	now := e.now()
	epsMap, onlineMap, metaMap := rt.snapshotPeerHints(now)
	for _, m := range verified.Snapshot.Members {
		if m.NodeKey == selfPub {
			continue
		}
		if existing := e.selector.AllCandidates(m.NodeKey); len(existing) > 0 {
			epsMap[m.NodeKey] = mergeEndpoints(epsMap[m.NodeKey], existing)
		}
		if _, _, hasDirect := e.selector.BestEndpoint(m.NodeKey); hasDirect {
			onlineMap[m.NodeKey] = true
		}
	}

	nm, err := rt.syncer.BuildNetMap(selfPub, epsMap, onlineMap)
	if err != nil {
		return err
	}
	for i := range nm.Peers {
		if hint, exists := metaMap[nm.Peers[i].NodeKey]; exists {
			nm.Peers[i].CanRelay = hint.canRelay
			nm.Peers[i].MeshSourceRoute = hint.sourceRoute
			for _, link := range hint.links {
				if verified.Contains(link.Target) && link.Proto.Valid() {
					nm.Peers[i].Links = append(nm.Peers[i].Links, types.PeerLink{Target: link.Target, Proto: link.Proto, RTTMillis: link.RTT, DatagramBudget: link.DatagramBudget})
				}
			}
			if hint.natKind != nat.KindUnknown {
				nm.Peers[i].NAT = natKindToReport(hint.natKind)
			}
		}
	}

	e.ownerInstalled = verified
	e.mu.Lock()
	e.ownerExpiresAt = verified.Snapshot.ExpiresAt
	e.mu.Unlock()
	if err := e.applyNetMap(nm, true); err != nil {
		return err
	}
	rt.setHasApplied(true)
	return nil
}
