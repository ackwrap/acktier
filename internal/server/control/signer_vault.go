package control

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"log"
	"os"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/secfile"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/types"
)

func (rt *tenantRuntime) legacySignerPath() string {
	if rt.tenantID == rt.server.defaultTenantID() {
		return rt.server.cfg.ManagedSignerPath
	}
	return ""
}

// loadManagedSigner validates and loads a tenant's managed Ed25519 signing key.
// It prefers the vault-sealed ciphertext stored in the database and falls back
// to the legacy managed-signer.json file for the default tenant.
func (rt *tenantRuntime) loadManagedSigner() error {
	rt.managedMu.Lock()
	defer rt.managedMu.Unlock()

	pinned, mode := rt.store.OwnerSetup()
	if mode != store.OwnerManaged && mode != store.OwnerLegacy {
		return nil
	}

	if sealed := rt.store.EncryptedSignerKey(); len(sealed) > 0 {
		return rt.loadVaultSignerLocked(pinned, mode, sealed)
	}

	path := rt.legacySignerPath()
	if path == "" {
		if mode == store.OwnerManaged {
			if rt.server.vault != nil {
				return fmt.Errorf("managed owner for tenant %s is missing its encrypted signer key", rt.tenantID)
			}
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
	_, active, _ := rt.store.OwnerTopology()
	if mode == store.OwnerLegacy {
		if err := rt.store.AdoptLegacyManagedOwner(pinned); err != nil {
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
	// Best-effort auto-migration of legacy file signer into the vault-encrypted DB column.
	if rt.server.vault != nil {
		if sealed, sealErr := rt.server.vault.SealSignerKey(rt.tenantID, priv); sealErr == nil {
			if err := rt.store.SetEncryptedSignerKey(sealed); err != nil {
				log.Printf("[managed-owner] migrate legacy signer to vault for tenant %s: %v", rt.tenantID, err)
			}
		}
	}
	rt.managed = &managedOwnerSigner{
		path:        path,
		key:         priv,
		lastVersion: lastVer,
		overlay:     overlay,
	}
	return nil
}

func (rt *tenantRuntime) loadVaultSignerLocked(pinned owner.Trust, mode store.OwnerMode, sealed []byte) error {
	if rt.server.vault == nil {
		return fmt.Errorf("managed owner for tenant %s requires a master key vault to decrypt its signer", rt.tenantID)
	}
	priv, err := rt.server.vault.OpenSignerKey(rt.tenantID, sealed)
	if err != nil {
		return fmt.Errorf("decrypt managed signer for tenant %s: %w", rt.tenantID, err)
	}
	if pinned.PublicKey != owner.NewTrust(priv.Public().(ed25519.PublicKey), 1).PublicKey {
		return errors.New("managed signer key does not match the pinned owner trust")
	}
	if rt.server.vault.NeedsRewrap(sealed) {
		if rewrapped, changed, rwErr := rt.server.vault.RewrapSignerKey(rt.tenantID, sealed); rwErr == nil && changed {
			if err := rt.store.SetEncryptedSignerKey(rewrapped); err != nil {
				log.Printf("[managed-owner] persist rewrapped signer for tenant %s: %v", rt.tenantID, err)
			}
		}
	}
	_, active, _ := rt.store.OwnerTopology()
	if mode == store.OwnerLegacy {
		if err := rt.store.AdoptLegacyManagedOwner(pinned); err != nil {
			return err
		}
		if active == nil {
			return nil
		}
	}
	lastVer := pinned.MinimumVersion
	overlay := pinned.Overlay
	if active != nil {
		if active.Checkpoint.Version > lastVer {
			lastVer = active.Checkpoint.Version
		}
		if active.Snapshot.Overlay != (types.Overlay{}) {
			overlay = active.Snapshot.Overlay
		}
	}
	rt.managed = &managedOwnerSigner{
		key:         priv,
		lastVersion: lastVer,
		overlay:     overlay,
	}
	return nil
}

func (rt *tenantRuntime) prepareManagedSignerLocked(trust owner.Trust, mode store.OwnerMode, overlay types.Overlay) (owner.Trust, ed25519.PrivateKey, error) {
	// Resuming a pending vault-backed setup.
	if mode == store.OwnerManagedPending && rt.server.vault != nil {
		if sealed := rt.store.EncryptedSignerKey(); len(sealed) > 0 {
			key, err := rt.server.vault.OpenSignerKey(rt.tenantID, sealed)
			if err != nil {
				return owner.Trust{}, nil, fmt.Errorf("resume pending vault signer: %w", err)
			}
			derived := owner.NewTrust(key.Public().(ed25519.PublicKey), 1)
			if derived.PublicKey != trust.PublicKey {
				return owner.Trust{}, nil, ErrManagedSignerExists
			}
			return trust, key, nil
		}
	}

	path := rt.legacySignerPath()
	// Check legacy file path when not using vault or resuming a legacy default setup.
	if path != "" && rt.server.vault == nil {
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
	if err := rt.store.PrepareManagedOwner(trust); err != nil {
		return owner.Trust{}, nil, err
	}

	if rt.server.vault != nil {
		sealed, err := rt.server.vault.SealSignerKey(rt.tenantID, key)
		if err != nil {
			return owner.Trust{}, nil, fmt.Errorf("seal managed signer for tenant %s: %w", rt.tenantID, err)
		}
		if err := rt.store.SetEncryptedSignerKey(sealed); err != nil {
			return owner.Trust{}, nil, fmt.Errorf("persist encrypted managed signer: %w", err)
		}
		return trust, key, nil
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
