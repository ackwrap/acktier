package control

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/secfile"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	defaultManagedValidFor    = 7 * 24 * time.Hour
	defaultManagedRenewBefore = 48 * time.Hour
	defaultManagedRenewTick   = 10 * time.Minute
)

var (
	ErrManagedOwnerDisabled = errors.New("center is not running in managed owner mode")
	ErrManagedSignerExists  = errors.New("managed signer file already exists without matching setup state")
	ErrManagedSetupOverlay  = errors.New("overlay differs from the pending managed setup")
)

// managedSignerState matches acktierd owner's signer.json schema so a center-managed
// signing key remains interoperable with offline owner tooling.
type managedSignerState struct {
	Seed        []byte        `json:"seed"`
	LastVersion uint64        `json:"lastVersion"`
	Overlay     types.Overlay `json:"overlay,omitzero"`
}

type managedOwnerSigner struct {
	path        string
	key         ed25519.PrivateKey
	lastVersion uint64
	overlay     types.Overlay
}

func (s *Server) managedValidFor() time.Duration {
	if s.cfg.ManagedValidFor > 0 {
		return s.cfg.ManagedValidFor
	}
	return defaultManagedValidFor
}

func (s *Server) managedRenewBefore() time.Duration {
	validFor := s.managedValidFor()
	renewBefore := s.cfg.ManagedRenewBefore
	if renewBefore <= 0 {
		renewBefore = defaultManagedRenewBefore
	}
	if half := validFor / 2; renewBefore > half {
		return half
	}
	return renewBefore
}

func (s *Server) managedRenewTick() time.Duration {
	if s.cfg.ManagedRenewTick > 0 {
		return s.cfg.ManagedRenewTick
	}
	return defaultManagedRenewTick
}

// OwnerMode reports the persisted signing mode (legacy records report external).
func (s *Server) OwnerMode() string {
	_, mode := s.store.OwnerSetup()
	switch mode {
	case store.OwnerUnbound, store.OwnerManagedPending:
		return "unbound"
	case store.OwnerManaged:
		return "managed"
	case store.OwnerTrustedNode:
		return "trusted-node"
	case store.OwnerTrustedWaiting:
		return "trusted-node-waiting"
	default:
		return "external"
	}
}

// ManagedOwnerEnabled reports whether this center holds a local signing key.
func (s *Server) ManagedOwnerEnabled() bool {
	s.managedMu.Lock()
	defer s.managedMu.Unlock()
	return s.managed != nil
}

// LoadManagedSigner validates a committed managed center's local key. An
// unbound or pending center continues to present the setup wizard.
func (s *Server) LoadManagedSigner() error {
	s.managedMu.Lock()
	defer s.managedMu.Unlock()
	pinned, mode := s.store.OwnerSetup()
	if mode != store.OwnerManaged && mode != store.OwnerLegacy {
		return nil
	}
	path := s.cfg.ManagedSignerPath
	if path == "" {
		if mode == store.OwnerManaged {
			return errors.New("managed owner has no signer path; restore its original signer and set -managed-signer")
		}
		return nil
	}
	state, priv, err := readManagedSignerFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if mode != store.OwnerManaged {
				return nil
			}
			return fmt.Errorf("managed owner signer is missing; restore the original key at %s: %w", path, err)
		}
		return err
	}
	if pinned.PublicKey != owner.NewTrust(priv.Public().(ed25519.PublicKey), 1).PublicKey {
		return errors.New("managed signer key does not match the pinned owner trust")
	}
	_, active, _ := s.store.OwnerTopology()
	if mode == store.OwnerLegacy {
		if err := s.store.AdoptLegacyManagedOwner(pinned); err != nil {
			return err
		}
		if active == nil {
			return nil // Resume the legacy partial setup with the same key.
		}
	}
	lastVer := state.LastVersion
	overlay := state.Overlay
	if active != nil {
		if active.Checkpoint.Version > lastVer {
			lastVer = active.Checkpoint.Version
		}
		if overlay == (types.Overlay{}) {
			overlay = active.Snapshot.Overlay
		}
	}
	if overlay == (types.Overlay{}) {
		overlay = pinned.Overlay
	}
	s.managed = &managedOwnerSigner{
		path:        path,
		key:         priv,
		lastVersion: lastVer,
		overlay:     overlay,
	}
	return nil
}

// InitializeManagedOwner prepares or resumes a local key and publishes the
// initial trust, authorization and draft together.
func (s *Server) InitializeManagedOwner(ipv4 netip.Prefix, ipv4Last netip.Addr, actor string) (owner.Trust, uint64, error) {
	s.managedMu.Lock()
	defer s.managedMu.Unlock()
	trust, mode := s.store.OwnerSetup()
	if mode != store.OwnerUnbound && mode != store.OwnerManagedPending {
		return owner.Trust{}, 0, store.ErrOwnerAlreadySet
	}

	usePendingOverlay := mode == store.OwnerManagedPending && !ipv4.IsValid() && !ipv4Last.IsValid()
	if !ipv4.IsValid() {
		ipv4 = types.DefaultPrivateIPv4Pool
		if !ipv4Last.IsValid() {
			ipv4Last = types.DefaultPrivateIPv4LastSubnet
		}
	}
	overlay := trust.Overlay
	if !usePendingOverlay {
		var err error
		overlay, err = owner.NewOverlay(ipv4, ipv4Last)
		if err != nil {
			return owner.Trust{}, 0, err
		}
	}
	if mode == store.OwnerManagedPending && overlay != trust.Overlay {
		return owner.Trust{}, 0, ErrManagedSetupOverlay
	}
	trust, priv, err := s.prepareManagedSigner(trust, mode, overlay)
	if err != nil {
		return owner.Trust{}, 0, err
	}

	pol := owner.Policy{
		Members:     []owner.Member{},
		ACL:         types.ACLPolicy{ACLs: []types.ACLGrantEntry{}},
		DNS:         types.DNSConfig{EnableMagicDNS: true, MagicDNSSuffix: "ack.internal"},
		Overlay:     overlay,
		STUNAddr:    defaultLiteralIPPort(s.cfg.STUNAddr),
		STUNAltAddr: defaultLiteralIPPort(s.cfg.STUNAltAddr),
	}
	if err := pol.IncludeCenterNode(s.cfg.CenterNodeKey); err != nil {
		return owner.Trust{}, 0, err
	}
	now := time.Now().UTC()
	snap, err := pol.Snapshot(1, now.Add(s.managedValidFor()))
	if err != nil {
		return owner.Trust{}, 0, err
	}
	env, err := owner.Sign(snap, priv, now)
	if err != nil {
		return owner.Trust{}, 0, err
	}

	ver, err := s.store.CompleteManagedOwner(trust, env, store.Draft{
		Name:   "Initial managed policy",
		Policy: pol,
	}, now,
		store.AuditEntry{Actor: actor, Action: "owner.bind_managed", Target: trust.NetworkID(), Result: "success"},
		store.AuditEntry{Actor: actor, Action: "authorization.managed_init", Result: "success"},
	)
	if err != nil {
		return owner.Trust{}, 0, fmt.Errorf("commit initial managed authorization: %w", err)
	}
	s.managed = &managedOwnerSigner{path: s.cfg.ManagedSignerPath, key: priv, lastVersion: ver, overlay: overlay}
	s.notifyOwnerPublication(nil)
	return trust, ver, nil
}

func (s *Server) prepareManagedSigner(trust owner.Trust, mode store.OwnerMode, overlay types.Overlay) (owner.Trust, ed25519.PrivateKey, error) {
	path := s.cfg.ManagedSignerPath
	if path != "" {
		state, key, err := readManagedSignerFile(path)
		if err == nil {
			derived := owner.NewTrust(key.Public().(ed25519.PublicKey), 1)
			if mode != store.OwnerManagedPending || state.LastVersion != 1 || state.Overlay != overlay || derived.PublicKey != trust.PublicKey {
				return owner.Trust{}, nil, ErrManagedSignerExists
			}
			return trust, key, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return owner.Trust{}, nil, err
		}
	}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		return owner.Trust{}, nil, err
	}
	trust = owner.NewTrust(pub, 1)
	trust.Overlay = overlay
	if err := s.store.PrepareManagedOwner(trust); err != nil {
		return owner.Trust{}, nil, err
	}
	if path != "" {
		state := managedSignerState{Seed: key.Seed(), LastVersion: 1, Overlay: overlay}
		if err := writeManagedSignerFile(path, state, secfile.WriteNewPrivate); err != nil {
			if errors.Is(err, os.ErrExist) {
				return owner.Trust{}, nil, ErrManagedSignerExists
			}
			return owner.Trust{}, nil, fmt.Errorf("persist managed signer: %w", err)
		}
	}
	return trust, key, nil
}

// signManagedPolicyLocked reserves a version before handing the signature to
// a managed action that commits against a verified policy base.
func (s *Server) signManagedPolicyLocked(policy owner.Policy, now time.Time) (types.OwnerAuthorization, error) {
	version := s.nextManagedVersionLocked()
	snapshot, err := policy.Snapshot(version, now.Add(s.managedValidFor()))
	if err != nil {
		return types.OwnerAuthorization{}, fmt.Errorf("%w: %v", store.ErrOwnerInvalid, err)
	}
	env, err := owner.Sign(snapshot, s.managed.key, now)
	if err != nil {
		return types.OwnerAuthorization{}, err
	}
	if err := s.reserveManagedVersionLocked(version, snapshot.Overlay); err != nil {
		return types.OwnerAuthorization{}, err
	}
	return env, nil
}

// ManagedPublishDraft signs the reviewed revision and commits it only if the
// draft and policy base are still current.
func (s *Server) ManagedPublishDraft(draft store.Draft, actor string) (*owner.Verified, error) {
	s.managedMu.Lock()
	defer s.managedMu.Unlock()
	if s.managed == nil {
		return nil, ErrManagedOwnerDisabled
	}
	pol := draft.Policy
	if pol.Overlay == (types.Overlay{}) {
		_, active, _ := s.store.OwnerTopology()
		if active != nil {
			pol.Overlay = active.Snapshot.Overlay
		} else {
			pol.Overlay = s.managed.overlay
		}
	}
	nextVer := s.nextManagedVersionLocked()
	now := time.Now().UTC()
	snap, err := pol.Snapshot(nextVer, now.Add(s.managedValidFor()))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", store.ErrOwnerInvalid, err)
	}
	env, err := owner.Sign(snap, s.managed.key, now)
	if err != nil {
		return nil, err
	}
	if err := s.reserveManagedVersionLocked(nextVer, snap.Overlay); err != nil {
		return nil, err
	}
	next, removed, err := s.store.PublishManagedDraft(env, draft.ID, draft.UpdatedAt, now, store.AuditEntry{
		Actor: actor, Action: "authorization.managed_publish", Result: "success",
	})
	if err != nil {
		return nil, err
	}
	s.notifyOwnerPublication(removed)
	return next, nil
}

// RenewManagedAuthorization re-signs the currently active snapshot unchanged
// with a fresh expiry window. When force is false, it renews only when the
// remaining lifetime is at or below ManagedRenewBefore (or already expired).
func (s *Server) RenewManagedAuthorization(actor string, force bool) (uint64, *owner.Verified, bool, error) {
	s.managedMu.Lock()
	defer s.managedMu.Unlock()
	if s.managed == nil {
		return 0, nil, false, ErrManagedOwnerDisabled
	}
	_, active, _ := s.store.OwnerTopology()
	if active == nil {
		return 0, nil, false, nil
	}
	now := time.Now().UTC()
	if !force && active.Snapshot.ExpiresAt.Sub(now) > s.managedRenewBefore() {
		return active.Checkpoint.Version, active, false, nil
	}
	nextVer := s.nextManagedVersionLocked()
	snap := active.Snapshot
	snap.Version = nextVer
	snap.ExpiresAt = now.Add(s.managedValidFor())
	env, err := owner.Sign(snap, s.managed.key, now)
	if err != nil {
		return 0, nil, false, err
	}
	if err := s.reserveManagedVersionLocked(nextVer, snap.Overlay); err != nil {
		return 0, nil, false, err
	}
	next, removed, err := s.store.PublishManagedRenewal(env, active.Checkpoint, now, store.AuditEntry{
		Actor: actor, Action: "authorization.managed_renew", Result: "success",
	})
	if err != nil {
		return 0, nil, false, err
	}
	s.notifyOwnerPublication(removed)
	return next.Checkpoint.Version, next, true, nil
}

// StartManagedRenewalLoop periodically checks whether a managed authorization
// is approaching expiration and renews it automatically.
func (s *Server) StartManagedRenewalLoop(ctx context.Context) {
	tick := s.managedRenewTick()
	go func() {
		s.tryManagedAutoRenew()
		ticker := time.NewTicker(tick)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.tryManagedAutoRenew()
			}
		}
	}()
}

func (s *Server) tryManagedAutoRenew() {
	if !s.ManagedOwnerEnabled() {
		return
	}
	ver, _, renewed, err := s.RenewManagedAuthorization("center-auto-renew", false)
	if err != nil {
		log.Printf("[managed-owner] automatic authorization renewal failed: %v", err)
		return
	}
	if renewed {
		log.Printf("[managed-owner] automatically renewed signed authorization to v%d", ver)
	}
}

// ExportCurrentTrust returns the public trust.json for provisioning nodes.
func (s *Server) ExportCurrentTrust() (owner.Trust, bool) {
	trust, ok := s.store.OwnerTrust()
	if !ok {
		return owner.Trust{}, false
	}
	_, active, _ := s.store.OwnerTopology()
	if active != nil {
		if active.Checkpoint.Version > trust.MinimumVersion {
			trust.MinimumVersion = active.Checkpoint.Version
		}
		if active.Snapshot.Overlay != (types.Overlay{}) {
			trust.Overlay = active.Snapshot.Overlay
		}
	}
	return trust, true
}

func (s *Server) nextManagedVersionLocked() uint64 {
	ver := s.managed.lastVersion
	if trust, ok := s.store.OwnerTrust(); ok && trust.MinimumVersion > 1 && trust.MinimumVersion-1 > ver {
		ver = trust.MinimumVersion - 1
	}
	if _, active, _ := s.store.OwnerTopology(); active != nil && active.Checkpoint.Version > ver {
		ver = active.Checkpoint.Version
	}
	return ver + 1
}

func (s *Server) reserveManagedVersionLocked(version uint64, overlay types.Overlay) error {
	if s.managed.path != "" {
		if err := writeManagedSignerFile(s.managed.path, managedSignerState{
			Seed:        s.managed.key.Seed(),
			LastVersion: version,
			Overlay:     overlay,
		}, secfile.WritePrivate); err != nil {
			return fmt.Errorf("persist managed signer version: %w", err)
		}
	}
	s.managed.lastVersion = version
	s.managed.overlay = overlay
	return nil
}

func writeManagedSignerFile(path string, state managedSignerState, write func(string, []byte) error) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := secfile.EnsurePrivateDir(dir); err != nil {
			return err
		}
	}
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	return write(path, append(raw, '\n'))
}

func readManagedSignerFile(path string) (managedSignerState, ed25519.PrivateKey, error) {
	if err := secfile.CheckPrivateFile(path); err != nil {
		return managedSignerState{}, nil, fmt.Errorf("check managed signer: %w", err)
	}
	var state managedSignerState
	if err := owner.ReadJSON(path, 4096, &state); err != nil {
		return managedSignerState{}, nil, fmt.Errorf("read managed signer: %w", err)
	}
	if len(state.Seed) != ed25519.SeedSize {
		return managedSignerState{}, nil, errors.New("managed signer seed is invalid")
	}
	return state, ed25519.NewKeyFromSeed(state.Seed), nil
}
