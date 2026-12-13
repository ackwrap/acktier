package gossip

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	// DefaultPolicyTTL is the offline validity window for decentralized
	// owner-signed policy snapshots so networks remain operational even when
	// the admin device stays offline for extended periods.
	DefaultPolicyTTL = 365 * 24 * time.Hour

	joinCodeRandomBytes = 16 // Encodes to 22 base64url chars (within 16-32 chars).
)

// JoinCodeEntry tracks a single-use enrollment code issued by LocalAdmin.
type JoinCodeEntry struct {
	Code        string    `json:"code"`
	AutoApprove bool      `json:"autoApprove"`
	ExpiresAt   time.Time `json:"expiresAt"`
	Used        bool      `json:"used"`
}

// PendingJoin represents a node waiting for manual owner approval.
type PendingJoin struct {
	NodeKey    types.PublicKey `json:"nodeKey"`
	Hostname   string          `json:"hostname"`
	JoinCode   string          `json:"joinCode"`
	ReceivedAt time.Time       `json:"receivedAt"`
}

// Admissions is the private, restartable state of single-use invitations.
type Admissions struct {
	Codes   map[string]JoinCodeEntry   `json:"codes,omitempty"`
	UsedBy  map[string]types.PublicKey `json:"usedBy,omitempty"`
	Pending []PendingJoin              `json:"pending,omitempty"`
}

func (s Admissions) Clone() Admissions {
	return Admissions{maps.Clone(s.Codes), maps.Clone(s.UsedBy), slices.Clone(s.Pending)}
}

// Fork returns a private candidate for a disk-backed administrative transaction.
func (a *LocalAdmin) Fork() *LocalAdmin {
	a.mu.RLock()
	defer a.mu.RUnlock()
	c := &LocalAdmin{ownerPriv: a.ownerPriv, rendezvousKey: a.rendezvousKey, adminNodeKey: a.adminNodeKey,
		policy: a.policy, env: a.env, verified: a.verified, version: a.version, nextMemberID: a.nextMemberID,
		policyTTL: a.policyTTL, joinCodes: make(map[string]*JoinCodeEntry, len(a.joinCodes)),
		codeUsedBy: maps.Clone(a.codeUsedBy), pending: maps.Clone(a.pending)}
	for k, v := range a.joinCodes {
		entry := *v
		c.joinCodes[k] = &entry
	}
	return c
}

func (a *LocalAdmin) Admissions() Admissions {
	a.mu.RLock()
	defer a.mu.RUnlock()
	s := Admissions{Codes: make(map[string]JoinCodeEntry, len(a.joinCodes)), UsedBy: maps.Clone(a.codeUsedBy)}
	for k, entry := range a.joinCodes {
		s.Codes[k] = *entry
	}
	for _, p := range a.pending {
		s.Pending = append(s.Pending, p)
	}
	return s
}

// RestoreAdmissions runs before the restored admin is published to callers.
func (a *LocalAdmin) RestoreAdmissions(self types.PublicKey, s Admissions) {
	a.adminNodeKey = self
	for k, entry := range s.Codes {
		a.joinCodes[k] = &entry
	}
	for k, key := range s.UsedBy {
		a.codeUsedBy[k] = key
	}
	for _, p := range s.Pending {
		a.pending[p.NodeKey] = p
	}
}

// LocalAdmin manages a decentralized AckTier network locally on an owner's
// device, issuing invites, allocating member addresses, and signing policy
// snapshots offline via internal/owner.
type LocalAdmin struct {
	mu            sync.RWMutex
	ownerPriv     ed25519.PrivateKey
	rendezvousKey []byte
	adminNodeKey  types.PublicKey
	policy        owner.Policy
	env           types.OwnerAuthorization
	verified      *owner.Verified
	version       uint64
	nextMemberID  types.NodeID
	policyTTL     time.Duration
	joinCodes     map[string]*JoinCodeEntry
	codeUsedBy    map[string]types.PublicKey
	pending       map[types.PublicKey]PendingJoin
}

// CreateNetwork initializes a fresh decentralized network with a new Ed25519
// owner key, a 32-byte rendezvous key, a private overlay pool, and the admin
// node enrolled as member #1 in signed policy version 1.
func CreateNetwork(adminNodeKey types.PublicKey, adminHostname string, autoIPv6 bool, now time.Time) (*LocalAdmin, error) {
	if adminNodeKey.IsZero() {
		return nil, errors.New("admin node key must not be zero")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	_, ownerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate owner signing key: %w", err)
	}
	rendezvousKey := make([]byte, RendezvousKeySize)
	if _, err := rand.Read(rendezvousKey); err != nil {
		return nil, fmt.Errorf("generate rendezvous key: %w", err)
	}

	overlay, err := owner.NewOverlay(types.DefaultPrivateIPv4Pool, types.DefaultPrivateIPv4LastSubnet)
	if err != nil {
		return nil, fmt.Errorf("create overlay: %w", err)
	}

	policy := owner.InitialPolicy(overlay)
	policy.AutoIPv6 = autoIPv6

	admin := &LocalAdmin{
		ownerPriv:     ownerPriv,
		rendezvousKey: rendezvousKey,
		adminNodeKey:  adminNodeKey,
		policy:        policy,
		nextMemberID:  1,
		policyTTL:     DefaultPolicyTTL,
		joinCodes:     make(map[string]*JoinCodeEntry),
		codeUsedBy:    make(map[string]types.PublicKey),
		pending:       make(map[types.PublicKey]PendingJoin),
	}

	member, err := admin.allocateMemberLocked(adminNodeKey, adminHostname, "admin")
	if err != nil {
		return nil, err
	}
	candidate := clonePolicy(admin.policy)
	candidate.Members = append(candidate.Members, member)

	env, verified, err := admin.signPolicyLocked(candidate, 1, now)
	if err != nil {
		return nil, err
	}
	admin.policy = candidate
	admin.env = env
	admin.verified = verified
	admin.version = verified.Checkpoint.Version
	admin.nextMemberID = member.ID + 1
	return admin, nil
}

// LoadAdmin restores a LocalAdmin from persisted key material, policy source,
// and its matching signed OwnerAuthorization envelope.
func LoadAdmin(ownerPriv ed25519.PrivateKey, rendezvousKey []byte, policy owner.Policy, env types.OwnerAuthorization) (*LocalAdmin, error) {
	if len(ownerPriv) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid owner Ed25519 private key")
	}
	if len(rendezvousKey) != RendezvousKeySize || isAllZero(rendezvousKey) {
		return nil, errors.New("invalid 32-byte rendezvous key")
	}

	pub := ownerPriv.Public().(ed25519.PublicKey)
	trust := owner.NewTrust(pub, 1)
	trust.Overlay = policy.Overlay
	verified, err := owner.Verify(trust, env)
	if err != nil {
		return nil, fmt.Errorf("verify persisted authorization: %w", err)
	}
	if !policy.MatchesSnapshot(verified.Snapshot) {
		return nil, errors.New("policy does not match signed authorization snapshot")
	}

	var maxID types.NodeID
	var adminKey types.PublicKey
	for _, m := range policy.Members {
		if m.ID > maxID {
			maxID = m.ID
		}
		if m.ID == 1 {
			adminKey = m.NodeKey
		}
	}
	if adminKey.IsZero() && len(policy.Members) > 0 {
		adminKey = policy.Members[0].NodeKey
	}

	return &LocalAdmin{
		ownerPriv:     bytes.Clone(ownerPriv),
		rendezvousKey: bytes.Clone(rendezvousKey),
		adminNodeKey:  adminKey,
		policy:        clonePolicy(policy),
		env:           cloneAuthorization(env),
		verified:      verified,
		version:       verified.Checkpoint.Version,
		nextMemberID:  maxID + 1,
		policyTTL:     DefaultPolicyTTL,
		joinCodes:     make(map[string]*JoinCodeEntry),
		codeUsedBy:    make(map[string]types.PublicKey),
		pending:       make(map[types.PublicKey]PendingJoin),
	}, nil
}

// RecoverAdmin restores administrative control of a decentralized network using
// an imported Ed25519 owner private key and rendezvous key. When existingPolicy
// is provided with a valid overlay, existing members and settings are preserved;
// otherwise a fresh overlay policy is created. The local adminNodeKey is ensured
// to be an approved member, and the policy is signed at max(minVersion, 2) so it
// supersedes initial v1 policies across the mesh.
func RecoverAdmin(
	ownerPriv ed25519.PrivateKey,
	rendezvousKey []byte,
	adminNodeKey types.PublicKey,
	hostname string,
	autoIPv6 bool,
	existingPolicy *owner.Policy,
	minVersion uint64,
	now time.Time,
) (*LocalAdmin, error) {
	if len(ownerPriv) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid owner Ed25519 private key")
	}
	if len(rendezvousKey) != RendezvousKeySize || isAllZero(rendezvousKey) {
		return nil, errors.New("invalid 32-byte rendezvous key")
	}
	if adminNodeKey.IsZero() {
		return nil, errors.New("admin node key must not be zero")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	version := minVersion
	if version < 2 {
		version = 2
	}

	var policy owner.Policy
	if existingPolicy != nil && existingPolicy.Overlay != (types.Overlay{}) {
		policy = clonePolicy(*existingPolicy)
		if autoIPv6 {
			policy.AutoIPv6 = true
		}
	} else {
		overlay, err := owner.NewOverlay(types.DefaultPrivateIPv4Pool, types.DefaultPrivateIPv4LastSubnet)
		if err != nil {
			return nil, fmt.Errorf("create overlay: %w", err)
		}
		policy = owner.InitialPolicy(overlay)
		policy.AutoIPv6 = autoIPv6
	}

	var maxID types.NodeID
	selfPresent := false
	for _, m := range policy.Members {
		if m.ID > maxID {
			maxID = m.ID
		}
		if m.NodeKey == adminNodeKey {
			selfPresent = true
		}
	}

	admin := &LocalAdmin{
		ownerPriv:     bytes.Clone(ownerPriv),
		rendezvousKey: bytes.Clone(rendezvousKey),
		adminNodeKey:  adminNodeKey,
		policy:        policy,
		nextMemberID:  maxID + 1,
		policyTTL:     DefaultPolicyTTL,
		joinCodes:     make(map[string]*JoinCodeEntry),
		codeUsedBy:    make(map[string]types.PublicKey),
		pending:       make(map[types.PublicKey]PendingJoin),
	}

	candidate := clonePolicy(admin.policy)
	if !selfPresent {
		member, err := admin.allocateMemberLocked(adminNodeKey, hostname, "admin")
		if err != nil {
			return nil, err
		}
		candidate.Members = append(candidate.Members, member)
		if member.ID >= admin.nextMemberID {
			admin.nextMemberID = member.ID + 1
		}
	}

	env, verified, err := admin.signPolicyLocked(candidate, version, now)
	if err != nil {
		return nil, err
	}
	admin.policy = candidate
	admin.env = env
	admin.verified = verified
	admin.version = verified.Checkpoint.Version
	return admin, nil
}

// CreateInvite mints a single-use enrollment code and returns both the structured
// Invite and its compact acktier-p2p://v1/ URI.
func (a *LocalAdmin) CreateInvite(ttl time.Duration, autoApprove bool, adminHints, relays []string, now time.Time) (Invite, string, error) {
	if ttl <= 0 {
		return Invite{}, "", errors.New("invite ttl must be positive")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	codeBytes := make([]byte, joinCodeRandomBytes)
	if _, err := rand.Read(codeBytes); err != nil {
		return Invite{}, "", fmt.Errorf("generate join code: %w", err)
	}
	code := base64.RawURLEncoding.EncodeToString(codeBytes)
	expiresAt := now.Add(ttl)

	a.mu.Lock()
	defer a.mu.Unlock()

	pub := a.ownerPriv.Public().(ed25519.PublicKey)
	inv := Invite{
		Version:       inviteVersion,
		OwnerPubKey:   bytes.Clone(pub),
		RendezvousKey: bytes.Clone(a.rendezvousKey),
		JoinCode:      code,
		AdminHints:    slices.Clone(adminHints),
		Relays:        slices.Clone(relays),
		ExpiresAt:     expiresAt.Unix(),
	}
	if !a.adminNodeKey.IsZero() {
		inv.AdminNodeKey = a.adminNodeKey.String()
	}
	uri, err := EncodeInvite(inv)
	if err != nil {
		return Invite{}, "", err
	}

	a.joinCodes[code] = &JoinCodeEntry{
		Code:        code,
		AutoApprove: autoApprove,
		ExpiresAt:   expiresAt,
		Used:        false,
	}
	return inv, uri, nil
}

// HandleJoinRequest validates a peer's join code and either enrolls the peer
// immediately (for auto-approve invites) or queues it for interactive approval.
func (a *LocalAdmin) HandleJoinRequest(nodeKey types.PublicKey, hostname, joinCode string, now time.Time) (bool, types.OwnerAuthorization, error) {
	if nodeKey.IsZero() {
		return false, types.OwnerAuthorization{}, errors.New("join request requires a valid node key")
	}
	joinCode = strings.TrimSpace(joinCode)
	if joinCode == "" {
		return false, types.OwnerAuthorization{}, errors.New("join code is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	entry, ok := a.joinCodes[joinCode]
	if !ok {
		return false, types.OwnerAuthorization{}, errors.New("unknown join code")
	}
	if !now.Before(entry.ExpiresAt) {
		return false, types.OwnerAuthorization{}, errors.New("join code has expired")
	}
	if entry.Used {
		if a.codeUsedBy[joinCode] == nodeKey && a.verified != nil && a.verified.Contains(nodeKey) {
			return true, cloneAuthorization(a.env), nil
		}
		return false, types.OwnerAuthorization{}, errors.New("join code has already been used")
	}
	if a.verified != nil && a.verified.Contains(nodeKey) {
		return true, cloneAuthorization(a.env), nil
	}

	if entry.AutoApprove {
		env, err := a.approveLocked(nodeKey, hostname, now)
		if err != nil {
			return false, types.OwnerAuthorization{}, err
		}
		entry.Used = true
		a.codeUsedBy[joinCode] = nodeKey
		delete(a.pending, nodeKey)
		return true, env, nil
	}

	a.pending[nodeKey] = PendingJoin{
		NodeKey:    nodeKey,
		Hostname:   types.NormalizeHostname(hostname),
		JoinCode:   joinCode,
		ReceivedAt: now,
	}
	return false, types.OwnerAuthorization{}, nil
}

// PendingJoins returns a deterministic snapshot of join requests awaiting
// manual owner approval.
func (a *LocalAdmin) PendingJoins() []PendingJoin {
	a.mu.RLock()
	defer a.mu.RUnlock()

	out := make([]PendingJoin, 0, len(a.pending))
	for _, req := range a.pending {
		out = append(out, req)
	}
	slices.SortFunc(out, func(x, y PendingJoin) int {
		if !x.ReceivedAt.Equal(y.ReceivedAt) {
			if x.ReceivedAt.Before(y.ReceivedAt) {
				return -1
			}
			return 1
		}
		return strings.Compare(x.NodeKey.String(), y.NodeKey.String())
	})
	return out
}

func (a *LocalAdmin) SamePending(key types.PublicKey, hostname, code string) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	p, ok := a.pending[key]
	return ok && p.Hostname == types.NormalizeHostname(hostname) && p.JoinCode == code
}

// ApprovePending enrolls a pending join request, assigns a unique overlay
// address, increments the policy version, and returns the newly signed
// OwnerAuthorization.
func (a *LocalAdmin) ApprovePending(nodeKey types.PublicKey, now time.Time) (types.OwnerAuthorization, error) {
	if nodeKey.IsZero() {
		return types.OwnerAuthorization{}, errors.New("node key must not be zero")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	req, ok := a.pending[nodeKey]
	if !ok {
		return types.OwnerAuthorization{}, errors.New("no pending join request for node")
	}
	entry := a.joinCodes[req.JoinCode]
	if entry == nil || !now.Before(entry.ExpiresAt) {
		return types.OwnerAuthorization{}, errors.New("join code is missing or expired")
	}
	if entry.Used && a.codeUsedBy[req.JoinCode] != nodeKey {
		return types.OwnerAuthorization{}, errors.New("join code has already been used by another node")
	}

	env, err := a.approveLocked(nodeKey, req.Hostname, now)
	if err != nil {
		return types.OwnerAuthorization{}, err
	}
	entry.Used = true
	a.codeUsedBy[req.JoinCode] = nodeKey
	delete(a.pending, nodeKey)
	return env, nil
}

// RevokeMember removes nodeKey from the policy, increments the policy version,
// and returns the newly signed OwnerAuthorization.
func (a *LocalAdmin) RevokeMember(nodeKey types.PublicKey, now time.Time) (types.OwnerAuthorization, error) {
	if nodeKey.IsZero() {
		return types.OwnerAuthorization{}, errors.New("node key must not be zero")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	idx := slices.IndexFunc(a.policy.Members, func(m owner.Member) bool {
		return m.NodeKey == nodeKey
	})
	if idx < 0 {
		return types.OwnerAuthorization{}, errors.New("member not found in policy")
	}

	candidate := clonePolicy(a.policy)
	candidate.Members = slices.Delete(candidate.Members, idx, idx+1)

	env, verified, err := a.signPolicyLocked(candidate, a.version+1, now)
	if err != nil {
		return types.OwnerAuthorization{}, err
	}
	a.policy = candidate
	a.env = env
	a.verified = verified
	a.version = verified.Checkpoint.Version
	delete(a.pending, nodeKey)
	return cloneAuthorization(env), nil
}

// CurrentAuthorization returns the latest signed OwnerAuthorization envelope
// and its verified projection.
func (a *LocalAdmin) CurrentAuthorization() (types.OwnerAuthorization, *owner.Verified) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return cloneAuthorization(a.env), a.verified
}

// Trust returns the pinned owner.Trust for this network.
func (a *LocalAdmin) Trust() owner.Trust {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.trustLocked()
}

// RendezvousKey returns a copy of the 32-byte symmetric signaling key.
func (a *LocalAdmin) RendezvousKey() []byte {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return bytes.Clone(a.rendezvousKey)
}

// OwnerPrivateKey returns a copy of the owner's Ed25519 private signing key.
func (a *LocalAdmin) OwnerPrivateKey() ed25519.PrivateKey {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return bytes.Clone(a.ownerPriv)
}

// Policy returns a copy of the current owner.Policy source.
func (a *LocalAdmin) Policy() owner.Policy {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return clonePolicy(a.policy)
}

// UpdatePolicy validates, signs, and commits an updated owner.Policy while
// preserving the pinned network overlay and protecting adminNodeKey (if non-zero)
// from accidental removal or address reassignment. It returns the newly signed
// OwnerAuthorization and any member public keys that were removed.
func (a *LocalAdmin) UpdatePolicy(updated owner.Policy, adminNodeKey types.PublicKey, now time.Time) (types.OwnerAuthorization, []types.PublicKey, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	candidate := clonePolicy(updated)
	candidate.Overlay = a.policy.Overlay
	if candidate.ACL.ACLs == nil {
		candidate.ACL.ACLs = []types.ACLGrantEntry{}
	}

	if !adminNodeKey.IsZero() {
		var prevAdmin *owner.Member
		for i := range a.policy.Members {
			if a.policy.Members[i].NodeKey == adminNodeKey {
				prevAdmin = &a.policy.Members[i]
				break
			}
		}
		if prevAdmin != nil {
			idx := slices.IndexFunc(candidate.Members, func(m owner.Member) bool {
				return m.NodeKey == adminNodeKey
			})
			if idx < 0 {
				return types.OwnerAuthorization{}, nil, errors.New("cannot remove the active decentralized admin node from policy")
			}
			candidate.Members[idx].ID = prevAdmin.ID
			candidate.Members[idx].IPv4 = prevAdmin.IPv4
			candidate.Members[idx].IPv6 = prevAdmin.IPv6
		}
	}

	stillPresent := make(map[types.PublicKey]struct{}, len(candidate.Members))
	var maxID types.NodeID
	for _, m := range candidate.Members {
		// Only the admission path can consume a join code and clear its request.
		if !a.verified.Contains(m.NodeKey) {
			return types.OwnerAuthorization{}, nil, errors.New("new members must join through an invitation before editing their policy")
		}
		stillPresent[m.NodeKey] = struct{}{}
		if m.ID > maxID {
			maxID = m.ID
		}
	}
	env, verified, err := a.signPolicyLocked(candidate, a.version+1, now)
	if err != nil {
		return types.OwnerAuthorization{}, nil, err
	}

	var removed []types.PublicKey
	for _, prev := range a.policy.Members {
		if _, ok := stillPresent[prev.NodeKey]; !ok {
			removed = append(removed, prev.NodeKey)
			delete(a.pending, prev.NodeKey)
		}
	}

	a.policy = candidate
	a.env = env
	a.verified = verified
	a.version = verified.Checkpoint.Version
	if maxID >= a.nextMemberID {
		a.nextMemberID = maxID + 1
	}
	return cloneAuthorization(env), removed, nil
}

func (a *LocalAdmin) trustLocked() owner.Trust {
	pub := a.ownerPriv.Public().(ed25519.PublicKey)
	t := owner.NewTrust(pub, 1)
	t.Overlay = a.policy.Overlay
	return t
}

func (a *LocalAdmin) approveLocked(nodeKey types.PublicKey, hostname string, now time.Time) (types.OwnerAuthorization, error) {
	member, err := a.allocateMemberLocked(nodeKey, hostname, "node")
	if err != nil {
		return types.OwnerAuthorization{}, err
	}
	candidate := clonePolicy(a.policy)
	candidate.Members = append(candidate.Members, member)

	env, verified, err := a.signPolicyLocked(candidate, a.version+1, now)
	if err != nil {
		return types.OwnerAuthorization{}, err
	}
	a.policy = candidate
	a.env = env
	a.verified = verified
	a.version = verified.Checkpoint.Version
	if member.ID >= a.nextMemberID {
		a.nextMemberID = member.ID + 1
	}
	return cloneAuthorization(env), nil
}

func (a *LocalAdmin) signPolicyLocked(policy owner.Policy, version uint64, now time.Time) (types.OwnerAuthorization, *owner.Verified, error) {
	ttl := a.policyTTL
	if ttl <= 0 {
		ttl = DefaultPolicyTTL
	}
	snap, err := policy.Snapshot(version, now.Add(ttl))
	if err != nil {
		return types.OwnerAuthorization{}, nil, fmt.Errorf("build policy snapshot v%d: %w", version, err)
	}
	env, err := owner.Sign(snap, a.ownerPriv, now)
	if err != nil {
		return types.OwnerAuthorization{}, nil, fmt.Errorf("sign policy snapshot v%d: %w", version, err)
	}
	// Gossip carries the JSON envelope, including base64 expansion and the
	// signature. Check that representation before advancing any admin state.
	wire, err := json.Marshal(env)
	if err != nil {
		return types.OwnerAuthorization{}, nil, fmt.Errorf("encode policy snapshot v%d: %w", version, err)
	}
	if len(wire) > protocol.MaxPolicySnapshotBytes {
		return types.OwnerAuthorization{}, nil, fmt.Errorf("decentralized policy is %d bytes (limit %d): %w", len(wire), protocol.MaxPolicySnapshotBytes, protocol.ErrFrameTooLarge)
	}
	trust := a.trustLocked()
	verified, err := owner.Verify(trust, env)
	if err != nil {
		return types.OwnerAuthorization{}, nil, fmt.Errorf("verify signed policy v%d: %w", version, err)
	}
	return env, verified, nil
}

func (a *LocalAdmin) allocateMemberLocked(nodeKey types.PublicKey, hostname, fallbackName string) (owner.Member, error) {
	if nodeKey.IsZero() {
		return owner.Member{}, errors.New("member node key must not be zero")
	}

	var maxID types.NodeID
	usedNames := make(map[string]bool, len(a.policy.Members))
	usedIPs := make(map[netip.Addr]bool, 2*len(a.policy.Members))
	for _, m := range a.policy.Members {
		if m.NodeKey == nodeKey {
			return owner.Member{}, errors.New("node is already a member")
		}
		if m.ID > maxID {
			maxID = m.ID
		}
		usedNames[m.Name] = true
		usedIPs[m.IPv4] = true
		if m.IPv6.IsValid() {
			usedIPs[m.IPv6] = true
		}
	}

	nextID := a.nextMemberID
	if nextID <= maxID {
		nextID = maxID + 1
	}
	if nextID == 0 {
		return owner.Member{}, errors.New("member ID space exhausted")
	}

	baseName := sanitizeMemberName(hostname, fallbackName)
	name := baseName
	for suffix := 2; usedNames[name] || !owner.ValidMemberName(name); suffix++ {
		name = fmt.Sprintf("%s-%d", baseName, suffix)
	}

	pool, _ := a.policy.Overlay.Pools()
	for ip := pool.Addr().Next(); a.policy.Overlay.Contains(ip); ip = ip.Next() {
		if !a.policy.Overlay.IsMemberAddr(ip) || usedIPs[ip] {
			continue
		}
		var ipv6 netip.Addr
		if a.policy.AutoIPv6 && a.policy.Overlay != (types.Overlay{}) {
			var err error
			ipv6, err = owner.AllocateMemberIPv6(a.policy.Overlay, ip, usedIPs)
			if err != nil {
				return owner.Member{}, err
			}
		}
		return owner.Member{
			ID:      nextID,
			NodeKey: nodeKey,
			Name:    name,
			IPv4:    ip,
			IPv6:    ipv6,
		}, nil
	}
	return owner.Member{}, errors.New("virtual IPv4 pool is exhausted")
}

func sanitizeMemberName(raw, fallback string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if dot := strings.IndexByte(s, '.'); dot >= 0 {
		s = s[:dot]
	}
	var b strings.Builder
	prevDash := false
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			prevDash = false
		case r == '-' || r == '_' || r == ' ':
			if b.Len() > 0 && !prevDash {
				b.WriteByte('-')
				prevDash = true
			}
		}
		if b.Len() >= 58 {
			break
		}
	}
	out := strings.Trim(b.String(), "-")
	if !owner.ValidMemberName(out) {
		if owner.ValidMemberName(fallback) {
			return fallback
		}
		return "node"
	}
	return out
}

func clonePolicy(p owner.Policy) owner.Policy {
	out := p
	out.Members = make([]owner.Member, len(p.Members))
	for i, m := range p.Members {
		mc := m
		mc.Routes = slices.Clone(m.Routes)
		mc.Tags = slices.Clone(m.Tags)
		out.Members[i] = mc
	}
	out.DNS.Nameservers = slices.Clone(p.DNS.Nameservers)
	out.ACL.ACLs = slices.Clone(p.ACL.ACLs)
	if p.ACL.Groups != nil {
		out.ACL.Groups = make(map[string][]string, len(p.ACL.Groups))
		for k, v := range p.ACL.Groups {
			out.ACL.Groups[k] = slices.Clone(v)
		}
	}
	if p.ACL.Hosts != nil {
		out.ACL.Hosts = make(map[string]string, len(p.ACL.Hosts))
		for k, v := range p.ACL.Hosts {
			out.ACL.Hosts[k] = v
		}
	}
	return out
}

func cloneAuthorization(env types.OwnerAuthorization) types.OwnerAuthorization {
	return types.OwnerAuthorization{
		Payload:   bytes.Clone(env.Payload),
		Signature: bytes.Clone(env.Signature),
	}
}
