package crypto

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

// Gossip uses the static node keys even before the first authorized NetMap.
// The clear header and sender key are authenticated; policy and chunk metadata
// are encrypted. A separate network-scoped key prevents cross-network replay.
const gossipHeader = protocol.HeaderMinSize + types.KeySize
const GossipOverhead = 12 + 16 // AES-GCM nonce and tag

func (m *Manager) gossipCipher(peer types.PublicKey, network string) (cipher.AEAD, error) {
	key, err := deriveSymmetricPeerKey(m.localPriv, m.localPub, peer, "acktier-policy-wire-v1:"+network)
	if err != nil {
		return nil, err
	}
	return newAESGCM(key)
}

func (m *Manager) SealGossip(peer types.PublicKey, network string, frame []byte) ([]byte, error) {
	if len(frame) < gossipHeader || types.PublicKey(frame[4:gossipHeader]) != m.localPub || peer.IsZero() || peer == m.localPub {
		return nil, errors.New("invalid gossip sender or recipient")
	}
	aead, err := m.gossipCipher(peer, network)
	if err != nil {
		return nil, err
	}
	out := make([]byte, gossipHeader+aead.NonceSize(), len(frame)+GossipOverhead)
	copy(out, frame[:gossipHeader])
	nonce := out[gossipHeader:]
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(out, nonce, frame[gossipHeader:], out[:gossipHeader]), nil
}

func (m *Manager) OpenGossip(network string, packet []byte) ([]byte, error) {
	if len(packet) < gossipHeader+GossipOverhead {
		return nil, errors.New("short gossip frame")
	}
	sender := types.PublicKey(packet[4:gossipHeader])
	if sender == m.localPub || sender.IsZero() {
		return nil, errors.New("invalid gossip sender")
	}
	aead, err := m.gossipCipher(sender, network)
	if err != nil {
		return nil, err
	}
	header := packet[:gossipHeader]
	end := gossipHeader + aead.NonceSize()
	out := make([]byte, gossipHeader, len(packet)-GossipOverhead)
	copy(out, header)
	return aead.Open(out, packet[gossipHeader:end], packet[end:], header)
}

// A group member can decrypt rendezvous beacons. Protect the bearer code
// separately so only the intended admin can redeem it for the sending key.
func (m *Manager) SealJoinCode(admin types.PublicKey, network, hostname, code string) (string, error) {
	aead, err := m.gossipCipher(admin, "join:"+network)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	aad := append([]byte(m.localPub.String()), hostname...)
	protected := aead.Seal(nonce, nonce, []byte(code), aad)
	return base64.RawURLEncoding.EncodeToString(protected), nil
}

func (m *Manager) OpenJoinCode(sender types.PublicKey, network, hostname, code string) (string, error) {
	sealed, err := base64.RawURLEncoding.DecodeString(code)
	if err != nil || len(sealed) <= GossipOverhead {
		return "", errors.New("invalid protected join code")
	}
	aead, err := m.gossipCipher(sender, "join:"+network)
	if err != nil {
		return "", err
	}
	n := aead.NonceSize()
	plain, err := aead.Open(nil, sealed[:n], sealed[n:], append([]byte(sender.String()), hostname...))
	return string(plain), err
}
