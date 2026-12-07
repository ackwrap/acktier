package engine

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/types"
)

// ErrAwaitingOwner indicates that the center has not provided active signed membership.
var ErrAwaitingOwner = errors.New("waiting for owner approval")

// configureEnrollmentLocked uses trust supplied by the administrator. A newly
// imported document stays provisional until registration in its network.
func (e *Engine) configureEnrollmentLocked(req UpRequest) (string, string, *owner.Trust, error) {
	centerTrust := e.ownerTrust
	if e.isDecentralizedActive() {
		centerTrust = nil
		if saved := e.stateMgr.Get().Owner; saved != nil {
			centerTrust = &saved.Trust
		}
	}
	secret, trust, err := owner.SplitEnrollmentCode(req.AuthKey)
	if err != nil {
		return "", "", nil, err
	}
	if path := strings.TrimSpace(req.OwnerTrustFile); path != "" {
		fileTrust, err := owner.LoadTrust(path)
		if err != nil {
			return "", "", nil, fmt.Errorf("load owner trust: %w", err)
		}
		if trust != nil {
			if fileTrust.PublicKey != trust.PublicKey {
				return "", "", nil, errors.New("managed enrollment code and owner trust file belong to different networks")
			}
			fileTrust.MinimumVersion = max(fileTrust.MinimumVersion, trust.MinimumVersion)
		}
		trust = &fileTrust
	} else if trust == nil && centerTrust == nil && req.EnrollmentTrust != "" {
		imported, err := owner.DecodeTrust([]byte(req.EnrollmentTrust))
		if err != nil {
			return "", "", nil, fmt.Errorf("invalid imported owner trust: %w", err)
		}
		return secret, imported.NetworkID(), &imported, nil
	}
	if trust != nil {
		if err := e.pinEnrollmentTrustLocked(trust); err != nil {
			return "", "", nil, err
		}
		centerTrust = trust
	}
	if e.requireOwner && centerTrust == nil && !req.TrustOnFirstUse {
		return "", "", nil, errors.New("no owner configured: enable first-use trust discovery over HTTPS")
	}
	if e.isDecentralizedActive() {
		if centerTrust == nil {
			return secret, "", nil, nil
		}
		return secret, centerTrust.NetworkID(), centerTrust, nil
	}
	return secret, e.ownerNetworkID, nil, nil
}

func (e *Engine) pinEnrollmentTrustLocked(trust *owner.Trust) error {
	pinned, err := e.stateMgr.ConfigureOwnerTrust(trust)
	if err != nil {
		return err
	}
	if !e.isDecentralizedActive() {
		e.ownerTrust = pinned
		e.ownerNetworkID = pinned.NetworkID()
	}
	return nil
}

// ownerRelayForControl routes relay credentials only to the configured origin,
// never to a host or TLS name taken from unsigned hints.
func ownerRelayForControl(u *url.URL) types.RelayNode {
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return types.RelayNode{
		ID: "default", Host: u.Hostname(), RelayAddr: net.JoinHostPort(u.Hostname(), port), UseTLS: u.Scheme == "https",
	}
}

// verifyOwnerMapLocked accepts only permissions covered by the pinned owner's
// signature. Record the checkpoint before interpreting a signed revocation.
// A non-nil verified result with ErrAwaitingOwner means a signed withdrawal or expiry.
func (e *Engine) verifyOwnerMapLocked(hints types.NetMap, relay types.RelayNode, importedTrust *owner.Trust) (types.NetMap, *owner.Verified, error) {
	trust, networkID := e.ownerTrust, e.ownerNetworkID
	if importedTrust != nil {
		trust, networkID = importedTrust, importedTrust.NetworkID()
	}
	if hints.OwnerNetworkID != networkID {
		return types.NetMap{}, nil, errors.New("control response does not match the pinned owner network")
	}
	var v *owner.Verified
	if hints.OwnerAuthorization != nil {
		var err error
		v, err = owner.Verify(*trust, *hints.OwnerAuthorization)
		if err != nil {
			return types.NetMap{}, nil, err
		}
	}
	if importedTrust != nil {
		if v != nil && v.Checkpoint.Version < importedTrust.MinimumVersion {
			return types.NetMap{}, nil, owner.ErrRollback
		}
		// The center may withhold the map from pending nodes. Persist only
		// the trust supplied out of band so the saved token can be retried.
		if err := e.pinEnrollmentTrustLocked(importedTrust); err != nil {
			return types.NetMap{}, nil, err
		}
	}
	if v == nil {
		return types.NetMap{}, nil, ErrAwaitingOwner
	}
	local := e.cryptoMgr.LocalPublicKey()
	excluded := !v.Contains(local)
	if err := e.stateMgr.RecordOwnerAuthorization(v.Checkpoint, v.Snapshot.Overlay, excluded); err != nil {
		return types.NetMap{}, nil, err
	}
	if excluded || !time.Now().Before(v.Snapshot.ExpiresAt) {
		return types.NetMap{}, v, ErrAwaitingOwner
	}
	nm := v.Project(hints, local, relay)
	if v.Contains(hints.CenterNodeKey) {
		nm.CenterNodeKey = hints.CenterNodeKey
	}
	return nm, v, nil
}

func (e *Engine) installOwnerMapLocked(nm types.NetMap, v *owner.Verified) error {
	previous := e.ownerInstalled
	live := e.isRunning()
	sameVersion := previous != nil && previous.Checkpoint == v.Checkpoint
	pureRenewal := live && previous != nil && !sameVersion &&
		v.Checkpoint.Version-previous.Checkpoint.Version == 1 &&
		v.Snapshot.ExpiresAt.After(previous.Snapshot.ExpiresAt) && v.Snapshot.SamePolicy(previous.Snapshot)
	if !live || (!sameVersion && !pureRenewal) {
		// Never carry sessions across an expired lease or a policy change.
		e.clearAuthorizationLocked()
	}
	e.ownerInstalled = v
	e.mu.Lock()
	e.ownerExpiresAt = v.Snapshot.ExpiresAt
	e.mu.Unlock()
	return e.applyNetMap(nm, true)
}

func (e *Engine) acceptOwnerMapLocked(hints *types.NetMap) bool {
	if hints == nil {
		return false
	}
	nm, v, err := e.verifyOwnerMapLocked(*hints, e.ownerRelay, nil)
	if err != nil {
		if v != nil && errors.Is(err, ErrAwaitingOwner) {
			if e.controlUntil.Load() != nil {
				e.suspendAuthorizationLocked()
			}
			return true
		}
		return false // Invalid hints never replace current authorization.
	}
	err = e.installOwnerMapLocked(nm, v)
	return err == nil || isLocalNetworkSyncError(err)
}

// controlDeadlineLocked is called with e.mu held.
func (e *Engine) controlDeadlineLocked(now time.Time) time.Time {
	until := now.Add(e.controlLeaseTTL)
	if e.ownerTrust != nil && e.ownerExpiresAt.Before(until) {
		until = e.ownerExpiresAt
	}
	return until
}

func (e *Engine) persistPendingOwnerToken(origin, serverURL, hostname, token string) error {
	if err := e.stateMgr.Update(func(s *state.ConfigState) {
		if s.ServerURL == "" {
			s.ServerURL = serverURL
		}
		if hostname != "" && s.Hostname == "" {
			s.Hostname = hostname
		}
		s.NodeTokens[origin] = token
	}); err != nil {
		return fmt.Errorf("persist pending registration: %w", err)
	}
	return nil
}
