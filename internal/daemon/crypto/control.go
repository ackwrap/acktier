package crypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"hash"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

type controlMAC struct {
	hash hash.Hash
	sum  [sha256.Size]byte
}

func newControlMAC(key [32]byte) *controlMAC {
	return &controlMAC{hash: hmac.New(sha256.New, key[:])}
}

type controlRecipient uint8

const (
	controlInputComplete controlRecipient = iota
	controlRecipientPeer
	controlRecipientLocal
)

// SignControl computes a 128-bit HMAC-SHA256 tag over the complete MAC input.
func (m *Manager) SignControl(peer types.PublicKey, data []byte) ([protocol.ControlAuthTagSize]byte, error) {
	return m.controlTag(peer, controlInputComplete, data)
}

// VerifyControl validates a control tag from an authorized peer in constant time.
func (m *Manager) VerifyControl(sender types.PublicKey, data []byte, tag [protocol.ControlAuthTagSize]byte) bool {
	want, err := m.controlTag(sender, controlInputComplete, data)
	return err == nil && hmac.Equal(want[:], tag[:])
}

// SignMeshHop authenticates the recipient key followed by the full mesh frame
// before its tag. Writing both segments separately preserves the wire MAC.
func (m *Manager) SignMeshHop(next types.PublicKey, frame []byte) ([protocol.ControlAuthTagSize]byte, error) {
	return m.controlTag(next, controlRecipientPeer, frame)
}

// VerifyMeshHop checks a mesh frame from the previous hop, bound to this node.
func (m *Manager) VerifyMeshHop(previous types.PublicKey, frame []byte, tag [protocol.ControlAuthTagSize]byte) bool {
	want, err := m.controlTag(previous, controlRecipientLocal, frame)
	return err == nil && hmac.Equal(want[:], tag[:])
}

func (m *Manager) controlTag(peer types.PublicKey, recipient controlRecipient, data []byte) ([protocol.ControlAuthTagSize]byte, error) {
	m.mu.RLock()
	pe := m.peers[peer]
	m.mu.RUnlock()
	if pe == nil || pe.controlMACs.New == nil {
		return [protocol.ControlAuthTagSize]byte{}, ErrUnknownPeer
	}

	mac := pe.controlMACs.Get().(*controlMAC)
	switch recipient {
	case controlRecipientPeer:
		_, _ = mac.hash.Write(pe.peerPub[:])
	case controlRecipientLocal:
		_, _ = mac.hash.Write(m.localPub[:])
	}
	_, _ = mac.hash.Write(data)
	tag := [protocol.ControlAuthTagSize]byte(mac.hash.Sum(mac.sum[:0]))
	mac.hash.Reset()
	pe.controlMACs.Put(mac)
	return tag, nil
}
