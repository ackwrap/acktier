// Package gossip implements decentralized offline-signed policy administration,
// peer-to-peer invite and recovery bundles, and anti-rollback NetMap synthesis
// on top of internal/owner.
package gossip

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/secfile"
	"github.com/ackwrap/acktier/pkg/types"
	"golang.org/x/crypto/argon2"
)

const (
	// InviteSchemePrefix identifies version-1 AckTier decentralized P2P invite URIs.
	InviteSchemePrefix = "acktier-p2p://v1/"

	inviteVersion    uint8 = 1
	recoveryVersion  uint8 = 1
	maxInviteBytes         = 16 * 1024
	maxRecoveryBytes       = 64 * 1024

	// RendezvousKeySize is the byte length of the symmetric signaling key.
	RendezvousKeySize = 32

	recoverySaltSize = 16
	argon2Time       = 3
	argon2MemoryKiB  = 64 * 1024
	argon2Threads    = 2
	argon2KeyLen     = 32
)

// Invite is the compact out-of-band bootstrap payload shared by a local network
// owner so a new peer can pin owner trust, join the signaling rendezvous, and
// submit a join request.
type Invite struct {
	Version       uint8    `json:"v"`
	OwnerPubKey   []byte   `json:"ok"`
	RendezvousKey []byte   `json:"rk"`
	JoinCode      string   `json:"jc"`
	AdminNodeKey  string   `json:"ak,omitempty"`
	AdminHints    []string `json:"ah,omitempty"`
	Relays        []string `json:"rl,omitempty"`
	ExpiresAt     int64    `json:"exp"`
}

// Trust returns the pinned owner.Trust derived from the invite's owner public key.
func (inv Invite) Trust(minimumVersion uint64) owner.Trust {
	if minimumVersion == 0 {
		minimumVersion = 1
	}
	return owner.NewTrust(ed25519.PublicKey(inv.OwnerPubKey), minimumVersion)
}

func validateInviteFields(inv Invite) error {
	if inv.Version != inviteVersion {
		return fmt.Errorf("unsupported invite version %d", inv.Version)
	}
	if len(inv.OwnerPubKey) != ed25519.PublicKeySize || isAllZero(inv.OwnerPubKey) {
		return errors.New("invite requires a non-zero 32-byte Ed25519 owner public key")
	}
	if len(inv.RendezvousKey) != RendezvousKeySize || isAllZero(inv.RendezvousKey) {
		return errors.New("invite requires a non-zero 32-byte rendezvous key")
	}
	if strings.TrimSpace(inv.JoinCode) == "" {
		return errors.New("invite requires a non-empty join code")
	}
	if key, err := types.ParsePublicKey(inv.AdminNodeKey); err != nil || key.IsZero() {
		return errors.New("invite requires a valid admin node key")
	}
	if inv.ExpiresAt <= 0 {
		return errors.New("invite requires a positive expiry timestamp")
	}
	return nil
}

// EncodeInvite validates inv, serializes it as compact JSON, and encodes it
// into an acktier-p2p://v1/ URI.
func EncodeInvite(inv Invite) (string, error) {
	if err := validateInviteFields(inv); err != nil {
		return "", err
	}
	raw, err := json.Marshal(inv)
	if err != nil {
		return "", fmt.Errorf("marshal invite: %w", err)
	}
	if len(raw) > maxInviteBytes {
		return "", errors.New("invite payload is too large")
	}
	return InviteSchemePrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeInvite parses and validates an acktier-p2p://v1/ invite URI against now.
func DecodeInvite(raw string, now time.Time) (Invite, error) {
	var inv Invite
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, InviteSchemePrefix) {
		return inv, errors.New("invalid invite prefix")
	}
	encoded := strings.TrimPrefix(trimmed, InviteSchemePrefix)
	if encoded == "" || len(encoded) > base64.RawURLEncoding.EncodedLen(maxInviteBytes) {
		return inv, errors.New("invalid invite length")
	}
	payload, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return inv, fmt.Errorf("decode invite base64: %w", err)
	}
	if len(payload) > maxInviteBytes {
		return inv, errors.New("invite payload is too large")
	}
	if err := owner.DecodeJSON(bytes.NewReader(payload), &inv); err != nil {
		return inv, fmt.Errorf("decode invite json: %w", err)
	}
	if err := validateInviteFields(inv); err != nil {
		return Invite{}, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if inv.ExpiresAt <= now.Unix() {
		return Invite{}, errors.New("invite has expired")
	}
	return inv, nil
}

// RecoveryBundle holds an Argon2id + AES-256-GCM encrypted backup of the network
// owner's Ed25519 signing key and rendezvous signaling key.
type RecoveryBundle struct {
	Version    uint8  `json:"version"`
	NetworkID  string `json:"networkId"`
	Salt       []byte `json:"salt"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

type recoveryPlaintext struct {
	OwnerSeed     []byte `json:"ownerSeed"`
	RendezvousKey []byte `json:"rendezvousKey"`
}

func recoveryAAD(version uint8, networkID string) []byte {
	return []byte(fmt.Sprintf("acktier-p2p-recovery-v%d:%s", version, networkID))
}

// ExportRecovery encrypts the owner Ed25519 private key and 32-byte rendezvous
// key under passphrase using Argon2id (t=3, m=64MiB, p=2) and AES-256-GCM.
func ExportRecovery(priv ed25519.PrivateKey, rendezvousKey []byte, passphrase string) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid owner Ed25519 private key")
	}
	if len(rendezvousKey) != RendezvousKeySize || isAllZero(rendezvousKey) {
		return nil, errors.New("invalid 32-byte rendezvous key")
	}
	if passphrase == "" {
		return nil, errors.New("recovery passphrase must not be empty")
	}

	pub := priv.Public().(ed25519.PublicKey)
	networkID := owner.NewTrust(pub, 1).NetworkID()

	salt := make([]byte, recoverySaltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate recovery salt: %w", err)
	}

	key := argon2.IDKey([]byte(passphrase), salt, argon2Time, argon2MemoryKiB, argon2Threads, argon2KeyLen)
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("init recovery cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init recovery gcm: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate recovery nonce: %w", err)
	}

	plaintext, err := json.Marshal(recoveryPlaintext{
		OwnerSeed:     priv.Seed(),
		RendezvousKey: rendezvousKey,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal recovery payload: %w", err)
	}
	defer clear(plaintext)

	aad := recoveryAAD(recoveryVersion, networkID)
	ciphertext := gcm.Seal(nil, nonce, plaintext, aad)

	bundle := RecoveryBundle{
		Version:    recoveryVersion,
		NetworkID:  networkID,
		Salt:       salt,
		Nonce:      nonce,
		Ciphertext: ciphertext,
	}
	out, err := json.Marshal(bundle)
	if err != nil {
		return nil, fmt.Errorf("marshal recovery bundle: %w", err)
	}
	return out, nil
}

// ImportRecovery decrypts and validates a JSON-encoded RecoveryBundle produced
// by ExportRecovery.
func ImportRecovery(data []byte, passphrase string) (ed25519.PrivateKey, []byte, error) {
	if passphrase == "" {
		return nil, nil, errors.New("recovery passphrase must not be empty")
	}
	if len(data) == 0 || len(data) > maxRecoveryBytes {
		return nil, nil, errors.New("invalid recovery bundle size")
	}

	var bundle RecoveryBundle
	if err := owner.DecodeJSON(bytes.NewReader(data), &bundle); err != nil {
		return nil, nil, fmt.Errorf("decode recovery bundle: %w", err)
	}
	if bundle.Version != recoveryVersion {
		return nil, nil, fmt.Errorf("unsupported recovery bundle version %d", bundle.Version)
	}
	if bundle.NetworkID == "" {
		return nil, nil, errors.New("recovery bundle missing networkId")
	}
	if len(bundle.Salt) < recoverySaltSize {
		return nil, nil, errors.New("recovery bundle salt is too short")
	}

	key := argon2.IDKey([]byte(passphrase), bundle.Salt, argon2Time, argon2MemoryKiB, argon2Threads, argon2KeyLen)
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, fmt.Errorf("init recovery cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, fmt.Errorf("init recovery gcm: %w", err)
	}
	if len(bundle.Nonce) != gcm.NonceSize() || len(bundle.Ciphertext) <= gcm.Overhead() {
		return nil, nil, errors.New("malformed recovery ciphertext or nonce")
	}

	aad := recoveryAAD(bundle.Version, bundle.NetworkID)
	plaintext, err := gcm.Open(nil, bundle.Nonce, bundle.Ciphertext, aad)
	if err != nil {
		return nil, nil, errors.New("decrypt recovery bundle: wrong passphrase or tampered bundle")
	}
	defer clear(plaintext)

	var pt recoveryPlaintext
	if err := owner.DecodeJSON(bytes.NewReader(plaintext), &pt); err != nil {
		return nil, nil, fmt.Errorf("decode recovery payload: %w", err)
	}
	if len(pt.OwnerSeed) != ed25519.SeedSize || isAllZero(pt.OwnerSeed) {
		return nil, nil, errors.New("recovery payload contains invalid owner key")
	}
	if len(pt.RendezvousKey) != RendezvousKeySize || isAllZero(pt.RendezvousKey) {
		return nil, nil, errors.New("recovery payload contains invalid rendezvous key")
	}

	priv := ed25519.NewKeyFromSeed(pt.OwnerSeed)
	pub := priv.Public().(ed25519.PublicKey)
	if gotID := owner.NewTrust(pub, 1).NetworkID(); gotID != bundle.NetworkID {
		return nil, nil, errors.New("recovery bundle networkId mismatch")
	}

	rv := bytes.Clone(pt.RendezvousKey)
	return priv, rv, nil
}

// WriteRecoveryFile writes an encrypted recovery bundle to path with private
// file permissions using internal/secfile.
func WriteRecoveryFile(path string, priv ed25519.PrivateKey, rendezvousKey []byte, passphrase string) error {
	data, err := ExportRecovery(priv, rendezvousKey, passphrase)
	if err != nil {
		return err
	}
	return secfile.WritePrivate(path, data)
}

// ReadRecoveryFile verifies private file permissions and imports an encrypted
// recovery bundle from path.
func ReadRecoveryFile(path, passphrase string) (ed25519.PrivateKey, []byte, error) {
	if err := secfile.CheckPrivateFile(path); err != nil {
		return nil, nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	return ImportRecovery(raw, passphrase)
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
