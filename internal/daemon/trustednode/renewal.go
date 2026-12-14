package trustednode

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	renewalFile     = "renewal.json"
	renewalLeadTime = 48 * time.Hour
	renewalInterval = 10 * time.Minute
)

type pendingRenewal struct {
	Base     owner.Checkpoint         `json:"base"`
	Envelope types.OwnerAuthorization `json:"authorization"`
}

type renewalCenter interface {
	GetOwnerAuthorization(context.Context) (*types.OwnerAuthorization, error)
	PublishOwnerAuthorization(context.Context, types.OwnerAuthorization) (uint64, error)
}

// WatchRenewal renews a paired signer's authorization independently of any UI.
// The saved pairing URL takes precedence over the legacy fallback.
func WatchRenewal(ctx context.Context, dir, fallbackURL, tlsCA string) {
	WatchRenewalWithOptions(ctx, dir, fallbackURL, tlsCA, false)
}

// WatchRenewalWithOptions renews a paired signer's authorization and optionally
// permits plaintext HTTP center origins for isolated lab testing.
func WatchRenewalWithOptions(ctx context.Context, dir, fallbackURL, tlsCA string, allowInsecureHTTP bool) {
	ticker := time.NewTicker(renewalInterval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		attempt, cancel := context.WithTimeout(ctx, 30*time.Second)
		version, err := checkRenewal(attempt, dir, fallbackURL, tlsCA, allowInsecureHTTP)
		cancel()
		if err != nil && ctx.Err() == nil {
			log.Printf("[trusted-node] automatic authorization renewal failed: %v", err)
		} else if version != 0 {
			log.Printf("[trusted-node] automatically renewed signed authorization to v%d", version)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func checkRenewal(ctx context.Context, dir, fallbackURL, tlsCA string, allowInsecureHTTP bool) (uint64, error) {
	if _, err := os.Lstat(filepath.Join(dir, SignerFile)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	var conn connectionMeta
	err := owner.ReadJSON(filepath.Join(dir, ConnectionFile), 4096, &conn)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	server := strings.TrimSpace(conn.CenterURL)
	if server == "" {
		server = strings.TrimSpace(fallbackURL)
	}
	if server == "" {
		return 0, errors.New("trusted node center URL is missing; reconnect the signer to its center")
	}
	cc, _, _, err := Client(dir, server, tlsCA)
	if err != nil {
		return 0, err
	}
	defer cc.CloseIdleConnections()
	cc.SetAllowInsecureHTTP(allowInsecureHTTP)
	return renewAuthorization(ctx, cc, dir, DefaultSignedTTL, false)
}

func renewAuthorization(ctx context.Context, cc renewalCenter, dir string, ttl time.Duration, force bool) (uint64, error) {
	lock, err := LockSigner(dir)
	if err != nil {
		return 0, err
	}
	defer lock.Close()
	signer, trust, err := LoadSigner(dir)
	if err != nil {
		return 0, err
	}
	if signer.PairingPending || signer.LastVersion == 0 {
		if force {
			return 0, errors.New("trusted node is not paired")
		}
		return 0, nil
	}
	activeEnvelope, err := cc.GetOwnerAuthorization(ctx)
	if err != nil {
		return 0, err
	}
	active, err := owner.Verify(trust, *activeEnvelope)
	if err != nil {
		return 0, err
	}
	if active.Checkpoint.Version < trust.MinimumVersion {
		return 0, owner.ErrRollback
	}

	now := time.Now().UTC()
	lastVersion := signer.LastVersion
	pending := pendingRenewal{Base: active.Checkpoint}
	err = owner.ReadJSON(filepath.Join(dir, renewalFile), owner.MaxEnvelope+512, &pending)
	switch {
	case err == nil:
		next, err := owner.Verify(trust, pending.Envelope)
		if err != nil {
			return 0, err
		}
		// A lost reply or interrupted local commit must not cause a second bump.
		if active.Checkpoint == next.Checkpoint {
			return commitRenewal(dir, signer, pending.Envelope, next)
		}
		if active.Checkpoint != pending.Base || next.Checkpoint.Version <= active.Checkpoint.Version ||
			signer.LastVersion != active.Checkpoint.Version || !next.Snapshot.SamePolicy(active.Snapshot) {
			return 0, owner.ErrRollback
		}
		if now.Before(next.Snapshot.ExpiresAt) {
			return publishRenewal(ctx, cc, dir, signer, pending.Envelope, next)
		}
		// Never assign different contents to an already signed version, even
		// when an outage outlasted the entire lifetime of the pending renewal.
		lastVersion = next.Checkpoint.Version
	case errors.Is(err, os.ErrNotExist):
		if !force && active.Snapshot.ExpiresAt.Sub(now) > renewalLeadTime {
			return 0, nil
		}
		var localEnvelope types.OwnerAuthorization
		if err := owner.ReadJSON(filepath.Join(dir, PublicationFile), owner.MaxEnvelope, &localEnvelope); err != nil {
			return 0, err
		}
		local, err := owner.Verify(trust, localEnvelope)
		if err != nil || local.Checkpoint != active.Checkpoint || lastVersion != active.Checkpoint.Version {
			return 0, errors.New("local signed snapshot differs from the active policy; reconcile the last manual publication")
		}
	default:
		return 0, err
	}

	nextSnapshot := active.Snapshot
	nextSnapshot.Version = lastVersion + 1
	nextSnapshot.ExpiresAt = now.Add(ttl)
	if nextSnapshot.Version == 0 || !nextSnapshot.ExpiresAt.After(active.Snapshot.ExpiresAt) {
		return 0, errors.New("renewal must use a higher version and later expiry")
	}
	env, err := owner.Sign(nextSnapshot, ed25519.NewKeyFromSeed(signer.Seed), now)
	if err != nil {
		return 0, err
	}
	next, err := owner.Verify(trust, env)
	if err != nil {
		return 0, err
	}
	pending.Envelope = env
	if err := writeOwnerFile(dir, renewalFile, pending); err != nil {
		return 0, err
	}
	return publishRenewal(ctx, cc, dir, signer, env, next)
}

func publishRenewal(ctx context.Context, cc renewalCenter, dir string, signer LocalSigner, env types.OwnerAuthorization, next *owner.Verified) (uint64, error) {
	version, err := cc.PublishOwnerAuthorization(ctx, env)
	if err != nil {
		return 0, err
	}
	if version != next.Checkpoint.Version {
		return 0, fmt.Errorf("center returned authorization v%d for renewal v%d", version, next.Checkpoint.Version)
	}
	return commitRenewal(dir, signer, env, next)
}

func commitRenewal(dir string, signer LocalSigner, env types.OwnerAuthorization, next *owner.Verified) (uint64, error) {
	version := next.Checkpoint.Version
	if version < signer.LastVersion {
		return 0, owner.ErrRollback
	}
	signer.LastVersion, signer.Overlay = version, next.Snapshot.Overlay
	if err := writeOwnerFile(dir, PublicationFile, env); err != nil {
		return 0, err
	}
	if err := writeOwnerFile(dir, SignerFile, signer); err != nil {
		return 0, err
	}
	if err := writeOwnerFile(dir, TrustFile, SignerTrust(signer, version)); err != nil {
		return 0, err
	}
	return version, os.Remove(filepath.Join(dir, renewalFile))
}

// Called under the signer lock before a different policy can reserve a version.
func requireNoPendingRenewal(dir string) error {
	_, err := os.Lstat(filepath.Join(dir, renewalFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return errors.New("authorization renewal is awaiting confirmation; retry after it completes")
}
