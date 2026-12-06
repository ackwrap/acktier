package trustednode

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/enrollment"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

// JoinLocal enrolls this device's own node profile using the local trusted signer.
// When lockState is true, JoinLocal acquires statePath+".lock"; pass false when
// the caller already holds the profile lock (e.g. mobilevpn).
func JoinLocal(
	ctx context.Context,
	cc *client.ControllerClient,
	dir, statePath, server, tlsCA string,
	lockState bool,
) error {
	if err := cc.ValidateTrustedCenter(server); err != nil {
		return err
	}
	if lockState {
		if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
			return err
		}
		stateLock, err := LockExclusiveFile(statePath + ".lock")
		if err != nil {
			return fmt.Errorf("lock node state: %w", err)
		}
		defer stateLock.Close()
	}
	signerLock, err := LockSigner(dir)
	if err != nil {
		return err
	}
	defer signerLock.Close()
	if err := requireNoPendingRenewal(dir); err != nil {
		return err
	}

	signer, trust, err := LoadSigner(dir)
	if err != nil {
		return err
	}
	local, err := state.LoadOrCreate(statePath)
	if err != nil {
		return err
	}
	profile := local.Get()
	origin := state.NormalizeServerOrigin(server)
	if (profile.ServerURL != "" && state.NormalizeServerOrigin(profile.ServerURL) != origin) ||
		(profile.Owner != nil && profile.Owner.Trust.PublicKey != trust.PublicKey) {
		return errors.New("this device's daemon profile belongs to a different network")
	}

	currentEnvelope, err := cc.GetOwnerAuthorization(ctx)
	if err != nil {
		return err
	}
	current, err := owner.Verify(trust, *currentEnvelope)
	if err != nil {
		return err
	}
	if current.Checkpoint.Version < trust.MinimumVersion ||
		current.Checkpoint.Version > signer.LastVersion {
		return owner.ErrRollback
	}
	if profile.Owner != nil {
		if err := profile.Owner.Checkpoint.Check(current.Checkpoint, profile.Owner.Trust.MinimumVersion); err != nil {
			return err
		}
	}
	if !time.Now().Before(current.Snapshot.ExpiresAt) {
		return errors.New("renew the active signed policy before enrolling this device")
	}

	var storedEnvelope types.OwnerAuthorization
	if err := owner.ReadJSON(filepath.Join(dir, PublicationFile), owner.MaxEnvelope, &storedEnvelope); err != nil {
		return err
	}
	stored, err := owner.Verify(trust, storedEnvelope)
	if err != nil {
		return err
	}
	nodeKey := profile.NodeKey.Public()
	if current.Contains(nodeKey) {
		if current.Checkpoint != stored.Checkpoint {
			return owner.ErrRollback
		}
		trust.MinimumVersion = current.Checkpoint.Version
	} else {
		if profile.Owner != nil && profile.Owner.Checkpoint.Version > 0 && !profile.Owner.Excluded {
			return errors.New("this device was removed from the active signed policy; review membership")
		}
		trust, err = authorizeLocalMember(ctx, cc, dir, signer, trust, current, stored, nodeKey)
		if err != nil {
			return err
		}
	}
	if profile.Owner != nil {
		if _, err := local.ConfigureOwnerTrust(&trust); err != nil {
			return err
		}
	}
	document, err := json.Marshal(trust)
	if err != nil {
		return err
	}
	request := client.UpOptions{
		ServerURL:         server,
		EnrollmentTrust:   string(document),
		AllowInsecureHTTP: cc.AllowInsecureHTTP(),
	}
	if local.TokenForServer(server) == "" {
		code, err := cc.CreateKey(ctx, "trusted-node-local", false, 1)
		if err != nil {
			return err
		}
		request.AuthKey = code.Key
		defer func() {
			revokeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			defer cancel()
			_ = cc.RevokeKey(revokeCtx, code.ID)
		}()
	}
	return enrollment.Register(ctx, statePath, tlsCA, request)
}

func authorizeLocalMember(
	ctx context.Context, cc *client.ControllerClient, dir string, signer LocalSigner,
	trust owner.Trust, current, stored *owner.Verified, key types.PublicKey,
) (owner.Trust, error) {
	if current.Checkpoint.Version >= stored.Checkpoint.Version && current.Checkpoint != stored.Checkpoint {
		return trust, owner.ErrRollback
	}
	path := filepath.Join(dir, PolicyFile)
	var policy owner.Policy
	if err := decodePolicySource(path, nil, &policy); err != nil {
		return trust, err
	}
	if policy.Overlay == (types.Overlay{}) {
		policy.Overlay = signer.Overlay
	}
	policy.Members = slices.DeleteFunc(policy.Members, func(m owner.Member) bool { return m.NodeKey == key })
	if len(policy.Members) == 0 && current.Snapshot.Members == nil {
		policy.Members = nil
	}
	expiry := current.Snapshot.ExpiresAt
	if !policy.MatchesSnapshot(current.Snapshot) {
		return trust, errors.New("local policy source does not match the active policy; review it before adding this device")
	}
	member, err := NextMember(policy, nil, key, "trusted-node", tun.EnrollmentIPv6Support(nil))
	if err != nil {
		return trust, err
	}
	policy.Members = append(policy.Members, member)
	next, err := policy.Snapshot(signer.LastVersion+1, expiry)
	if err != nil {
		return trust, err
	}
	next.NetworkID = current.Snapshot.NetworkID
	if stored.Checkpoint != current.Checkpoint && !policy.MatchesSnapshot(stored.Snapshot) {
		return trust, owner.ErrRollback
	}
	if err := writeOwnerFile(dir, PolicyFile, policy); err != nil {
		return trust, err
	}
	signer, env, err := saveSnapshot(dir, signer, next, time.Now())
	if err != nil {
		return trust, err
	}
	version, err := publishSnapshot(ctx, cc, dir, signer, env)
	if err != nil {
		return trust, err
	}
	return SignerTrust(signer, version), nil
}

// PrepareMember builds a draft member for a pending join request without copying
// unverified route hints.
func PrepareMember(
	ctx context.Context, cc *client.ControllerClient, signer LocalSigner, trust owner.Trust, input io.Reader,
) (owner.Member, error) {
	var req struct {
		NodeKey types.PublicKey `json:"nodeKey"`
		Name    string          `json:"name"`
		Draft   owner.Policy    `json:"draft"`
	}
	const limit = owner.MaxPayload + 4096
	raw, err := io.ReadAll(io.LimitReader(input, limit+1))
	if err != nil {
		return owner.Member{}, err
	}
	if len(raw) > limit || owner.DecodeJSON(bytes.NewReader(raw), &req) != nil {
		return owner.Member{}, errors.New("invalid device approval request")
	}
	return prepareMember(ctx, cc, signer, trust, req.NodeKey, req.Name, req.Draft)
}

// PrepareMemberFromPolicy prepares a pending member from the SDK's policy JSON.
func PrepareMemberFromPolicy(
	ctx context.Context, cc *client.ControllerClient, dir string, nodeKey types.PublicKey, name string, policyJSON []byte,
) (owner.Member, error) {
	if len(policyJSON) == 0 {
		return owner.Member{}, errors.New("policy JSON is required")
	}
	var policy owner.Policy
	if err := decodePolicySource("", policyJSON, &policy); err != nil {
		return owner.Member{}, err
	}
	signer, trust, err := LoadSigner(dir)
	if err != nil {
		return owner.Member{}, err
	}
	return prepareMember(ctx, cc, signer, trust, nodeKey, name, policy)
}

func prepareMember(
	ctx context.Context, cc *client.ControllerClient, signer LocalSigner, trust owner.Trust,
	nodeKey types.PublicKey, name string, policy owner.Policy,
) (owner.Member, error) {
	if nodeKey.IsZero() {
		return owner.Member{}, errors.New("invalid device approval request")
	}
	active, err := ReadActive(ctx, cc, trust, signer.LastVersion)
	if err != nil {
		return owner.Member{}, err
	}
	if active.Contains(nodeKey) {
		return owner.Member{}, errors.New("this device is already a signed member")
	}
	pending, err := cc.OwnerJoinRequests(ctx)
	if err != nil {
		return owner.Member{}, err
	}
	index := slices.IndexFunc(pending, func(record types.OwnerJoinRequest) bool { return record.NodeKey == nodeKey })
	if index < 0 {
		return owner.Member{}, errors.New("this join request is no longer pending")
	}
	if policy.Overlay == (types.Overlay{}) {
		policy.Overlay = active.Snapshot.Overlay
	}
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		name = "device"
	}
	member, err := NextMember(policy, active.Snapshot.Members, nodeKey, name, pending[index].IPv6Support)
	if err != nil {
		return owner.Member{}, err
	}
	policy.Members = append(policy.Members, member)
	if err := policy.Check(); err != nil {
		return owner.Member{}, err
	}
	return member, nil
}

func NextMember(policy owner.Policy, current []owner.Member, key types.PublicKey, baseName string, ipv6Support types.IPv6Support) (owner.Member, error) {
	var maxID types.NodeID
	count := len(policy.Members) + len(current)
	usedNames := make(map[string]bool, count)
	usedIPs := make(map[netip.Addr]bool, 2*count)
	for _, member := range slices.Concat(policy.Members, current) {
		if member.NodeKey == key {
			return owner.Member{}, errors.New("this device is already in the policy")
		}
		maxID = max(maxID, member.ID)
		usedNames[member.Name] = true
		usedIPs[member.IPv4] = true
		if member.IPv6.IsValid() {
			usedIPs[member.IPv6] = true
		}
	}
	if maxID == ^types.NodeID(0) {
		return owner.Member{}, errors.New("member ID space exhausted")
	}
	if err := policy.Overlay.Validate(); err != nil {
		return owner.Member{}, err
	}
	name := baseName
	for suffix := 2; usedNames[name]; suffix++ {
		name = fmt.Sprintf("%s-%d", baseName, suffix)
	}
	pool, _ := policy.Overlay.Pools()
	autoIPv6 := policy.AutoIPv6 && ipv6Support == types.IPv6Supported
	for ip := pool.Addr().Next(); policy.Overlay.Contains(ip); ip = ip.Next() {
		if !policy.Overlay.IsMemberAddr(ip) || usedIPs[ip] {
			continue
		}
		var pair netip.Addr
		if autoIPv6 && policy.Overlay != (types.Overlay{}) {
			var err error
			pair, err = owner.AllocateMemberIPv6(policy.Overlay, ip, usedIPs)
			if err != nil {
				return owner.Member{}, err
			}
		}
		return owner.Member{ID: maxID + 1, NodeKey: key, Name: name, IPv4: ip, IPv6: pair}, nil
	}
	return owner.Member{}, errors.New("virtual IPv4 pool is exhausted")
}
