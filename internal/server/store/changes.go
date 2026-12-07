package store

import (
	"slices"
	"strings"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

// stateChange names the rows changed by a store mutation. Keep registration's
// node, enrollment code, ID allocation, and audit record in the same commit.
type stateChange struct {
	addsActiveNode                                                bool
	registrationRefresh                                           bool
	registrationConnectivity                                      string
	node                                                          types.NodeID
	completedInvites                                              []types.NodeID
	key, retiredKey, draft, inventory                             string
	nextID, unsignedPolicy, owner, password, delegation, cfTunnel bool
	publication                                                   *PublicationRecord
	prunedVersion                                                 uint64
	audit                                                         []AuditEntry
}

const registrationConnectivityPrefix = "registration-connectivity:"

func registrationConnectivityKind(source string, key types.PublicKey) string {
	return registrationConnectivityPrefix + source + ":" + key.String()
}

// RegistrationConnectivityNode identifies a committed connectivity-only change.
// The writing center handles it after updating presence; only other replicas
// should schedule a broadcast in response to the store notification.
func (s *FileStore) RegistrationConnectivityNode(kind string) (key types.PublicKey, local bool, ok bool) {
	payload, ok := strings.CutPrefix(kind, registrationConnectivityPrefix)
	if !ok {
		return key, false, false
	}
	source, rawKey, ok := strings.Cut(payload, ":")
	if !ok || source == "" {
		return key, false, false
	}
	key, err := types.ParsePublicKey(rawKey)
	return key, source == s.registrationSource, err == nil && !key.IsZero()
}

func (s *FileStore) commitLocked(change stateChange, audit ...AuditEntry) error {
	prev := s.data.Audit
	if len(audit) != 0 {
		change.audit = slices.Clone(audit)
		for i := range change.audit {
			if change.audit[i].At.IsZero() {
				change.audit[i].At = time.Now().UTC()
			}
		}
		s.data.Audit = append(slices.Clone(prev), change.audit...)
		if over := len(s.data.Audit) - maxAuditEntries; over > 0 {
			s.data.Audit = slices.Delete(s.data.Audit, 0, over)
		}
	}
	if err := s.saveLocked(change); err != nil {
		s.data.Audit = prev
		return err
	}
	return nil
}
