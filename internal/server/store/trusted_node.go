package store

import (
	"crypto/subtle"
	"errors"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/types"
)

var ErrTrustedNodePairing = errors.New("trusted node pairing code is invalid or expired")

func (s *FileStore) BeginTrustedNodePairing(hash string, expires time.Time, audit AuditEntry) error {
	s.mu.Lock()
	defer s.finishWrite()
	prev := s.data.Owner
	if prev != nil && prev.Mode != OwnerTrustedWaiting {
		return ErrOwnerAlreadySet
	}
	s.data.Owner = &storedOwner{Mode: OwnerTrustedWaiting, PairingHash: hash, PairingExpires: expires}
	if err := s.commitLocked(stateChange{owner: true}, audit); err != nil {
		s.data.Owner = prev
		return err
	}
	return nil
}

// CancelTrustedNodePairing invalidates the code without affecting a completed binding.
func (s *FileStore) CancelTrustedNodePairing(audit AuditEntry) error {
	s.mu.Lock()
	defer s.finishWrite()
	prev := s.data.Owner
	if prev == nil {
		return nil
	}
	if prev.Mode != OwnerTrustedWaiting {
		return ErrOwnerAlreadySet
	}
	s.data.Owner = nil
	if err := s.commitLocked(stateChange{owner: true}, audit); err != nil {
		s.data.Owner = prev
		return err
	}
	return nil
}

func (s *FileStore) PairTrustedNode(hash string, trust owner.Trust, env types.OwnerAuthorization, now time.Time) (uint64, error) {
	s.mu.Lock()
	defer s.finishWrite()
	if !s.data.Owner.acceptsPairing(hash, now) {
		return 0, ErrTrustedNodePairing
	}
	if err := trust.Validate(); err != nil {
		return 0, errors.Join(ErrOwnerInvalid, err)
	}
	pin := &storedOwner{Mode: OwnerTrustedNode, Trust: trust}
	v, _, err := s.publishOwnerLocked(pin, env, now, publicationUpdate{}, AuditEntry{
		Actor: "trusted-node", Action: "owner.pair_trusted_node", Result: "success",
	})
	if err != nil {
		return 0, err
	}
	return v.Checkpoint.Version, nil
}

func (s *FileStore) TrustedNodePairingAllowed(hash string, now time.Time) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.data.Owner.acceptsPairing(hash, now)
}

func (p *storedOwner) acceptsPairing(hash string, now time.Time) bool {
	return p != nil && p.Mode == OwnerTrustedWaiting && now.Before(p.PairingExpires) &&
		subtle.ConstantTimeCompare([]byte(hash), []byte(p.PairingHash)) == 1
}
