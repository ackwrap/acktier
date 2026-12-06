package control

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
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
func (rt *tenantRuntime) OwnerMode() string {
	_, mode := rt.store.OwnerSetup()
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

// ManagedOwnerEnabled reports whether this tenant holds a local/vault signing key.
func (rt *tenantRuntime) ManagedOwnerEnabled() bool {
	rt.managedMu.Lock()
	defer rt.managedMu.Unlock()
	return rt.managed != nil
}

// LoadManagedSigner validates committed managed signers for the default tenant
// and, in multi-tenant mode, all active tenants in PlatformStore.
func (s *Server) LoadManagedSigner() error {
	if err := s.tenantRuntime.loadManagedSigner(); err != nil {
		return err
	}
	if s.platform == nil {
		return nil
	}
	tenants, err := s.platform.ListTenants(context.Background())
	if err != nil {
		return err
	}
	defID := s.defaultTenantID()
	for _, rec := range tenants {
		s.applyTenantQuota(rec)
		if rec.ID == defID || rec.Status != store.TenantStatusActive {
			continue
		}
		if _, err := s.tenantRuntimeFor(rec.ID); err != nil {
			log.Printf("[managed-owner] preload tenant %s: %v", rec.ID, err)
		}
	}
	return nil
}

// InitializeManagedOwner prepares or resumes a local/vault key and publishes the
// initial trust, authorization and draft together for this tenant.
func (rt *tenantRuntime) InitializeManagedOwner(ipv4 netip.Prefix, ipv4Last netip.Addr, actor string) (owner.Trust, uint64, error) {
	rt.managedMu.Lock()
	defer rt.managedMu.Unlock()
	trust, mode := rt.store.OwnerSetup()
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
	trust, priv, err := rt.prepareManagedSignerLocked(trust, mode, overlay)
	if err != nil {
		return owner.Trust{}, 0, err
	}

	pol := owner.InitialPolicy(overlay)
	pol.STUNAddr = defaultLiteralIPPort(rt.server.cfg.STUNAddr)
	pol.STUNAltAddr = defaultLiteralIPPort(rt.server.cfg.STUNAltAddr)
	if err := pol.IncludeCenterNode(rt.server.centerNodeKeyFor(rt.tenantID)); err != nil {
		return owner.Trust{}, 0, err
	}
	now := time.Now().UTC()
	snap, err := pol.Snapshot(1, now.Add(rt.server.managedValidFor()))
	if err != nil {
		return owner.Trust{}, 0, err
	}
	env, err := owner.Sign(snap, priv, now)
	if err != nil {
		return owner.Trust{}, 0, err
	}

	ver, err := rt.store.CompleteManagedOwner(trust, env, store.Draft{
		Name:   "Initial managed policy",
		Policy: pol,
	}, now,
		store.AuditEntry{Actor: actor, Action: "owner.bind_managed", Target: trust.NetworkID(), Result: "success"},
		store.AuditEntry{Actor: actor, Action: "authorization.managed_init", Result: "success"},
	)
	if err != nil {
		return owner.Trust{}, 0, fmt.Errorf("commit initial managed authorization: %w", err)
	}
	path := ""
	if rt.server.vault == nil {
		path = rt.legacySignerPath()
	}
	rt.managed = &managedOwnerSigner{path: path, key: priv, lastVersion: ver, overlay: overlay}
	rt.notifyOwnerPublication(nil)
	return trust, ver, nil
}

// signManagedPolicyLocked reserves a version before handing the signature to
// a managed action that commits against a verified policy base.
func (rt *tenantRuntime) signManagedPolicyLocked(policy owner.Policy, now time.Time) (types.OwnerAuthorization, error) {
	version := rt.nextManagedVersionLocked()
	snapshot, err := policy.Snapshot(version, now.Add(rt.server.managedValidFor()))
	if err != nil {
		return types.OwnerAuthorization{}, fmt.Errorf("%w: %v", store.ErrOwnerInvalid, err)
	}
	env, err := owner.Sign(snapshot, rt.managed.key, now)
	if err != nil {
		return types.OwnerAuthorization{}, err
	}
	if err := rt.reserveManagedVersionLocked(version, snapshot.Overlay); err != nil {
		return types.OwnerAuthorization{}, err
	}
	return env, nil
}

// ManagedPublishDraft signs the reviewed revision and commits it only if the
// draft and policy base are still current.
func (rt *tenantRuntime) ManagedPublishDraft(draft store.Draft, actor string) (*owner.Verified, error) {
	rt.managedMu.Lock()
	defer rt.managedMu.Unlock()
	if rt.managed == nil {
		return nil, ErrManagedOwnerDisabled
	}
	pol := draft.Policy
	if pol.Overlay == (types.Overlay{}) {
		_, active, _ := rt.store.OwnerTopology()
		if active != nil {
			pol.Overlay = active.Snapshot.Overlay
		} else {
			pol.Overlay = rt.managed.overlay
		}
	}
	nextVer := rt.nextManagedVersionLocked()
	now := time.Now().UTC()
	snap, err := pol.Snapshot(nextVer, now.Add(rt.server.managedValidFor()))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", store.ErrOwnerInvalid, err)
	}
	env, err := owner.Sign(snap, rt.managed.key, now)
	if err != nil {
		return nil, err
	}
	if err := rt.reserveManagedVersionLocked(nextVer, snap.Overlay); err != nil {
		return nil, err
	}
	next, removed, err := rt.store.PublishManagedDraft(env, draft.ID, draft.UpdatedAt, now, store.AuditEntry{
		Actor: actor, Action: "authorization.managed_publish", Result: "success",
	})
	if err != nil {
		return nil, err
	}
	rt.notifyOwnerPublication(removed)
	return next, nil
}

// RenewManagedAuthorization re-signs the currently active snapshot unchanged
// with a fresh expiry window. When force is false, it renews only when the
// remaining lifetime is at or below ManagedRenewBefore (or already expired).
func (rt *tenantRuntime) RenewManagedAuthorization(actor string, force bool) (uint64, *owner.Verified, bool, error) {
	rt.managedMu.Lock()
	defer rt.managedMu.Unlock()
	if rt.managed == nil {
		return 0, nil, false, ErrManagedOwnerDisabled
	}
	_, active, _ := rt.store.OwnerTopology()
	if active == nil {
		return 0, nil, false, nil
	}
	now := time.Now().UTC()
	if !force && active.Snapshot.ExpiresAt.Sub(now) > rt.server.managedRenewBefore() {
		return active.Checkpoint.Version, active, false, nil
	}
	nextVer := rt.nextManagedVersionLocked()
	snap := active.Snapshot
	snap.Version = nextVer
	snap.ExpiresAt = now.Add(rt.server.managedValidFor())
	env, err := owner.Sign(snap, rt.managed.key, now)
	if err != nil {
		return 0, nil, false, err
	}
	if err := rt.reserveManagedVersionLocked(nextVer, snap.Overlay); err != nil {
		return 0, nil, false, err
	}
	next, removed, err := rt.store.PublishManagedRenewal(env, active.Checkpoint, now, store.AuditEntry{
		Actor: actor, Action: "authorization.managed_renew", Result: "success",
	})
	if err != nil {
		return 0, nil, false, err
	}
	rt.notifyOwnerPublication(removed)
	return next.Checkpoint.Version, next, true, nil
}

// StartManagedRenewalLoop periodically checks whether any active managed tenant's
// authorization is approaching expiration and renews it automatically.
func (s *Server) StartManagedRenewalLoop(ctx context.Context) {
	tick := s.managedRenewTick()
	go func() {
		s.tryManagedAutoRenewAll(ctx)
		ticker := time.NewTicker(tick)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.tryManagedAutoRenewAll(ctx)
			}
		}
	}()
}

func (s *Server) tryManagedAutoRenewAll(ctx context.Context) {
	if s.platform == nil {
		s.tenantRuntime.tryManagedAutoRenew()
		return
	}
	tenants, err := s.platform.ListTenants(ctx)
	if err != nil {
		log.Printf("[managed-owner] list tenants for auto-renew: %v", err)
		return
	}
	for _, rec := range tenants {
		if ctx.Err() != nil {
			return
		}
		if rec.Status != store.TenantStatusActive {
			continue
		}
		rt, err := s.tenantRuntimeFor(rec.ID)
		if err != nil {
			continue
		}
		rt.tryManagedAutoRenew()
	}
}

func (rt *tenantRuntime) tryManagedAutoRenew() {
	if !rt.ManagedOwnerEnabled() {
		return
	}
	ver, _, renewed, err := rt.RenewManagedAuthorization("center-auto-renew", false)
	if err != nil {
		log.Printf("[managed-owner] tenant=%s automatic authorization renewal failed: %v", rt.tenantID, err)
		return
	}
	if renewed {
		log.Printf("[managed-owner] tenant=%s automatically renewed signed authorization to v%d", rt.tenantID, ver)
	}
}

// ExportCurrentTrust returns the public trust.json for provisioning nodes.
func (rt *tenantRuntime) ExportCurrentTrust() (owner.Trust, bool) {
	trust, ok := rt.store.OwnerTrust()
	if !ok {
		return owner.Trust{}, false
	}
	_, active, _ := rt.store.OwnerTopology()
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

func (rt *tenantRuntime) nextManagedVersionLocked() uint64 {
	ver := rt.managed.lastVersion
	if trust, ok := rt.store.OwnerTrust(); ok && trust.MinimumVersion > 1 && trust.MinimumVersion-1 > ver {
		ver = trust.MinimumVersion - 1
	}
	if _, active, _ := rt.store.OwnerTopology(); active != nil && active.Checkpoint.Version > ver {
		ver = active.Checkpoint.Version
	}
	return ver + 1
}

func (rt *tenantRuntime) reserveManagedVersionLocked(version uint64, overlay types.Overlay) error {
	if rt.managed.path != "" {
		if err := writeManagedSignerFile(rt.managed.path, managedSignerState{
			Seed:        rt.managed.key.Seed(),
			LastVersion: version,
			Overlay:     overlay,
		}, secfile.WritePrivate); err != nil {
			return fmt.Errorf("persist managed signer version: %w", err)
		}
	}
	rt.managed.lastVersion = version
	rt.managed.overlay = overlay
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
