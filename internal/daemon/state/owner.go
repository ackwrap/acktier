package state

import (
	"errors"
	"fmt"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/types"
)

// OwnerState persists the pin and monotonic authorization watermark together.
type OwnerState struct {
	Trust      owner.Trust      `json:"trust"`
	Checkpoint owner.Checkpoint `json:"checkpoint"`
	Overlay    types.Overlay    `json:"overlay,omitzero"`
	Excluded   bool             `json:"excluded,omitempty"` // The latest verified snapshot omits this node.
}

// ConfigureOwner uses the saved pin when the flag is omitted. Replacing it
// requires explicitly provisioning a new state, never a control response.
func (m *Manager) ConfigureOwner(trustFile string) (*owner.Trust, error) {
	if trustFile == "" {
		return m.ConfigureOwnerTrust(nil)
	}
	input, err := owner.LoadTrust(trustFile)
	if err != nil {
		return nil, fmt.Errorf("load owner trust: %w", err)
	}
	return m.ConfigureOwnerTrust(&input)
}

// ConfigureOwnerTrust pins trust received out of band or opens the saved pin.
// A new provisioning document may raise the minimum version but never repin.
func (m *Manager) ConfigureOwnerTrust(input *owner.Trust) (*owner.Trust, error) {
	if input != nil {
		if err := input.Validate(); err != nil {
			return nil, err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	prev := m.state.Owner
	if prev == nil && input == nil {
		return nil, nil
	}
	if m.path == "" {
		return nil, errors.New("owner-locked mode requires persistent node state")
	}
	var next OwnerState
	if prev == nil {
		next.Trust = *input
	} else {
		if err := prev.Trust.Validate(); err != nil {
			return nil, err
		}
		if err := prev.Checkpoint.Validate(); err != nil {
			return nil, err
		}
		if err := prev.Overlay.Validate(); err != nil {
			return nil, err
		}
		next = *prev
		if input != nil {
			if input.PublicKey != prev.Trust.PublicKey {
				return nil, errors.New("configured owner key does not match the pinned node state")
			}
			next.Trust.MinimumVersion = max(next.Trust.MinimumVersion, input.MinimumVersion)
		}
	}
	if prev == nil || next != *prev {
		m.state.Owner = &next
		if err := m.saveLocked(); err != nil {
			m.state.Owner = prev
			return nil, fmt.Errorf("persist owner trust: %w", err)
		}
	}
	result := next.Trust
	return &result, nil
}

// RecordOwnerAuthorization persists a verified version before it may authorize
// traffic or revoke the previous snapshot. Identical updates require no I/O.
func (m *Manager) RecordOwnerAuthorization(next owner.Checkpoint, overlay types.Overlay, excluded bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	pinned := m.state.Owner
	if pinned == nil {
		return errors.New("owner trust is not configured")
	}
	if err := pinned.Checkpoint.Check(next, pinned.Trust.MinimumVersion); err != nil {
		return err
	}
	if pinned.Checkpoint == next && pinned.Overlay == overlay && pinned.Excluded == excluded {
		return nil
	}
	prev := *pinned
	pinned.Checkpoint, pinned.Overlay, pinned.Excluded = next, overlay, excluded
	if err := m.saveLocked(); err != nil {
		*pinned = prev
		return fmt.Errorf("persist owner authorization version: %w", err)
	}
	return nil
}
