package main

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/enrollment"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

// The desktop invokes this after pairing. The signer approves only the key
// loaded from this device's daemon profile; the data plane still verifies the
// returned policy normally and stores its own authorization checkpoint.
func joinTrustedLocalNode(ctx context.Context, cc *client.ControllerClient, dir, path, server, tlsCA string) error {
	stateLock, err := lockEnrollmentState(path)
	if err != nil {
		return err
	}
	defer stateLock.Close()
	signerLock, err := lockTrustedSigner(dir)
	if err != nil {
		return err
	}
	defer signerLock.Close()

	signer, trust, err := loadTrustedSigner(dir)
	if err != nil {
		return err
	}
	local, err := state.LoadOrCreate(path)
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
	if err := owner.ReadJSON(filepath.Join(dir, publicationFile), owner.MaxEnvelope, &storedEnvelope); err != nil {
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
		trust, err = authorizeTrustedLocalMember(ctx, cc, dir, signer, trust, current, stored, nodeKey)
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
	request := client.UpOptions{ServerURL: server, EnrollmentTrust: string(document)}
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
	return enrollment.Register(ctx, path, tlsCA, request)
}

func authorizeTrustedLocalMember(
	ctx context.Context, cc *client.ControllerClient, dir string, signer localSigner,
	trust owner.Trust, current, stored *owner.Verified, key types.PublicKey,
) (owner.Trust, error) {
	if current.Checkpoint.Version >= stored.Checkpoint.Version && current.Checkpoint != stored.Checkpoint {
		return trust, owner.ErrRollback
	}
	path := filepath.Join(dir, trustedPolicyFile)
	var policy owner.Policy
	if err := readTrustedPolicy(path, &policy); err != nil {
		return trust, err
	}
	if policy.Overlay == (types.Overlay{}) {
		policy.Overlay = signer.Overlay
	}
	// A failed publication can leave the same local addition staged in the
	// source. Reconstruct the base and recheck it before retrying.
	policy.Members = slices.DeleteFunc(policy.Members, func(m owner.Member) bool { return m.NodeKey == key })
	if len(policy.Members) == 0 && current.Snapshot.Members == nil {
		policy.Members = nil
	}
	expiry := current.Snapshot.ExpiresAt
	base, err := policy.Snapshot(current.Checkpoint.Version, expiry)
	if err != nil {
		return trust, err
	}
	base.NetworkID = current.Snapshot.NetworkID
	if !base.SamePolicy(current.Snapshot) {
		return trust, errors.New("local policy source does not match the active policy; review it before adding this device")
	}
	member, err := nextTrustedMember(policy, nil, key, "trusted-node")
	if err != nil {
		return trust, err
	}
	policy.Members = append(policy.Members, member)
	next, err := policy.Snapshot(signer.LastVersion+1, expiry)
	if err != nil {
		return trust, err
	}
	next.NetworkID = base.NetworkID
	if stored.Checkpoint != current.Checkpoint && !stored.Snapshot.SamePolicy(next) {
		return trust, owner.ErrRollback
	}
	if err := writeOwnerFile(dir, trustedPolicyFile, policy); err != nil {
		return trust, err
	}
	signer, env, err := saveTrustedSnapshot(dir, signer, next, time.Now())
	if err != nil {
		return trust, err
	}
	version, err := publishTrustedSnapshot(ctx, cc, dir, signer, env)
	if err != nil {
		return trust, err
	}
	return trustedNodeTrust(signer, version), nil
}
