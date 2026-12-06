package store

import "github.com/ackwrap/acktier/pkg/types"

// RevokeNodeKey retires only the requested key. A concurrent key rotation
// cannot revoke its replacement, even if the node ID is unchanged.
func (s *FileStore) RevokeNodeKey(key types.PublicKey, audit AuditEntry) error {
	s.mu.Lock()
	defer s.finishWrite()
	record, ok := s.findByNodeKeyLocked(key)
	if !ok {
		if s.data.RetiredKeys[key.String()] {
			return nil
		}
		return ErrNotFound
	}
	var change stateChange
	s.retireNodeKeyLocked(key, record, &change)
	if change.node == 0 && change.retiredKey == "" {
		return nil
	}
	audit.Detail = record.Node.Hostname
	if err := s.commitLocked(change, audit); err != nil {
		s.undoNodeRetirementLocked(change, record)
		return err
	}
	return nil
}

// A signed member may be retired before it ever registers. In that case
// persist the retired key without creating a coordination record.
func (s *FileStore) retireNodeKeyLocked(key types.PublicKey, record StoredNode, change *stateChange) {
	if keyText := key.String(); !s.data.RetiredKeys[keyText] {
		s.data.RetiredKeys[keyText] = true
		change.retiredKey = keyText
	}
	if record.Node.ID != 0 && !record.Node.KeyRevoked {
		record.Node.KeyRevoked = true
		record.Node.Online = false
		record.Node.Links = nil
		record.Node.Endpoints = nil
		record.InviteID, record.InvitePending = "", false
		record.TokenHash = ""
		record.NodeToken = ""
		change.node = record.Node.ID
		s.data.Nodes[change.node] = record
	}
}

func (s *FileStore) undoNodeRetirementLocked(change stateChange, previous StoredNode) {
	if change.node != 0 {
		s.data.Nodes[change.node] = previous
	}
	if change.retiredKey != "" {
		delete(s.data.RetiredKeys, change.retiredKey)
	}
}
