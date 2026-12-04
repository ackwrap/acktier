package trustednode

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

// RenameMember publishes a DNS name change against the current signed policy.
func RenameMember(ctx context.Context, cc *client.ControllerClient, dir string, key types.PublicKey, name string, ttl time.Duration) (uint64, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if !owner.ValidMemberName(name) {
		return 0, errors.New("invalid member DNS name")
	}
	if ttl <= 0 {
		ttl = DefaultSignedTTL
	}
	lock, err := LockSigner(dir)
	if err != nil {
		return 0, err
	}
	defer lock.Close()
	if err := requireNoPendingRenewal(dir); err != nil {
		return 0, err
	}
	signer, trust, err := LoadSigner(dir)
	if err != nil {
		return 0, err
	}
	active, err := ReadActive(ctx, cc, trust, signer.LastVersion)
	if err != nil {
		return 0, err
	}

	var policy owner.Policy
	if err := decodePolicySource(filepath.Join(dir, PolicyFile), nil, &policy); err != nil {
		return 0, err
	}
	if policy.Overlay == (types.Overlay{}) {
		policy.Overlay = active.Snapshot.Overlay
	}
	idx := slices.IndexFunc(policy.Members, func(m owner.Member) bool { return m.NodeKey == key })
	if idx < 0 || !active.Contains(key) {
		return 0, errors.New("member not found in current trusted-node policy")
	}
	base, err := policy.Snapshot(active.Checkpoint.Version, active.Snapshot.ExpiresAt)
	if err != nil {
		return 0, err
	}
	base.NetworkID = active.Snapshot.NetworkID
	if !base.SamePolicy(active.Snapshot) {
		// The center can commit a rename even if its reply or the local
		// policy write was lost. Accept a retry only for that exact change.
		base.Members[idx].Name = name
		if !base.SamePolicy(active.Snapshot) {
			return 0, errors.New("local policy source does not match the active policy; review it before renaming")
		}
		version := active.Checkpoint.Version
		if err := writeOwnerFile(dir, TrustFile, SignerTrust(signer, version)); err != nil {
			return version, err
		}
		return version, writeOwnerFile(dir, PolicyFile, policy)
	}
	if policy.Members[idx].Name == name {
		return active.Checkpoint.Version, nil
	}

	policy.Members[idx].Name = name
	now := time.Now().UTC()
	snapshot, err := policy.Snapshot(signer.LastVersion+1, now.Add(ttl))
	if err != nil {
		return 0, err
	}
	next, env, err := saveSnapshot(dir, signer, snapshot, now)
	if err != nil {
		return 0, err
	}
	version, err := publishSnapshot(ctx, cc, dir, next, env)
	if err != nil {
		return version, err
	}
	return version, writeOwnerFile(dir, PolicyFile, policy)
}
