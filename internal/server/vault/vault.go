package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ackwrap/acktier/internal/secfile"
)

const (
	// KeySize is the required length in bytes of a Vault master key (KEK).
	KeySize = 32

	blobVersionV1 byte = 0x01
	keyIDSize          = 8
	gcmNonceSize       = 12
	gcmTagSize         = 16
	headerSize         = 1 + keyIDSize + gcmNonceSize
	minBlobSize        = headerSize + gcmTagSize

	hkdfSalt        = "acktier-signer-vault-v1"
	signerAADPrefix = "acktier-signer-v1:"
	secretAADPrefix = "acktier-secret-v1:"

	keyFileVersion = 1
)

var (
	ErrInvalidKeyLength   = errors.New("vault: key must be 32 bytes")
	ErrInvalidTenantID    = errors.New("vault: invalid tenant id")
	ErrInvalidPurpose     = errors.New("vault: invalid secret purpose")
	ErrInvalidSignerKey   = errors.New("vault: invalid ed25519 private key")
	ErrInvalidCiphertext  = errors.New("vault: invalid sealed ciphertext")
	ErrUnsupportedVersion = errors.New("vault: unsupported sealed blob version")
	ErrUnknownKeyID       = errors.New("vault: unknown key id")
	ErrDecryptFailed      = errors.New("vault: authentication or decryption failed")
)

type keyEntry struct {
	id  [keyIDSize]byte
	kek [KeySize]byte
}

// Vault provides multi-tenant envelope encryption for managed Ed25519 signing
// keys and tenant-scoped secrets. It is immutable after creation and safe for
// concurrent use.
type Vault struct {
	primary keyEntry
	keys    map[[keyIDSize]byte][KeySize]byte
}

type masterKeyFile struct {
	Version  int      `json:"version"`
	Primary  string   `json:"primary"`
	Previous []string `json:"previous,omitempty"`
}

// New constructs a Vault with a primary 32-byte KEK and optional previous KEKs
// used to decrypt legacy blobs during zero-downtime key rotation.
func New(primaryKey []byte, previousKeys ...[]byte) (*Vault, error) {
	if len(primaryKey) != KeySize {
		return nil, fmt.Errorf("%w: got %d bytes", ErrInvalidKeyLength, len(primaryKey))
	}
	v := &Vault{
		primary: makeKeyEntry(primaryKey),
		keys:    make(map[[keyIDSize]byte][KeySize]byte, 1+len(previousKeys)),
	}
	v.keys[v.primary.id] = v.primary.kek

	for i, prev := range previousKeys {
		if len(prev) != KeySize {
			return nil, fmt.Errorf("%w: previous key %d has %d bytes", ErrInvalidKeyLength, i, len(prev))
		}
		entry := makeKeyEntry(prev)
		if _, exists := v.keys[entry.id]; !exists {
			v.keys[entry.id] = entry.kek
		}
	}
	return v, nil
}

// LoadOrCreateFile loads a master key file from path, creating one with private
// permissions if it does not yet exist. Both JSON key-ring files (supporting
// primary + previous keys) and raw hex/base64 single-key files are accepted.
// If path is empty, an ephemeral in-memory key is generated for testing.
func LoadOrCreateFile(path string) (*Vault, error) {
	if path == "" {
		var ephemeral [KeySize]byte
		if _, err := io.ReadFull(rand.Reader, ephemeral[:]); err != nil {
			return nil, fmt.Errorf("vault: generate ephemeral key: %w", err)
		}
		defer clear(ephemeral[:])
		return New(ephemeral[:])
	}

	v, err := readMasterKeyFile(path)
	if err == nil {
		return v, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("vault: read master key file %s: %w", path, err)
	}

	var primary [KeySize]byte
	if _, err := io.ReadFull(rand.Reader, primary[:]); err != nil {
		return nil, fmt.Errorf("vault: generate master key: %w", err)
	}
	defer clear(primary[:])

	doc := masterKeyFile{
		Version: keyFileVersion,
		Primary: hex.EncodeToString(primary[:]),
	}
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("vault: marshal master key file: %w", err)
	}
	encoded = append(encoded, '\n')
	if err := secfile.WriteNewPrivate(path, encoded); err != nil {
		if errors.Is(err, os.ErrExist) {
			return readMasterKeyFile(path)
		}
		return nil, fmt.Errorf("vault: write master key file %s: %w", path, err)
	}
	return New(primary[:])
}

func readMasterKeyFile(path string) (*Vault, error) {
	if err := secfile.CheckPrivateFile(path); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	return parseKeyFile(raw)
}

func parseKeyFile(raw []byte) (*Vault, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("%w: empty master key file", ErrInvalidKeyLength)
	}
	if trimmed[0] == '{' {
		var doc masterKeyFile
		if err := json.Unmarshal(trimmed, &doc); err != nil {
			return nil, fmt.Errorf("vault: parse master key JSON: %w", err)
		}
		if doc.Version != keyFileVersion {
			return nil, fmt.Errorf("vault: unsupported master key file version %d", doc.Version)
		}
		primary, err := ParseKeyEnv(doc.Primary)
		if err != nil {
			return nil, fmt.Errorf("vault: parse primary key: %w", err)
		}
		defer clear(primary)
		prevs := make([][]byte, 0, len(doc.Previous))
		defer func() {
			for _, p := range prevs {
				clear(p)
			}
		}()
		for i, p := range doc.Previous {
			decoded, err := ParseKeyEnv(p)
			if err != nil {
				return nil, fmt.Errorf("vault: parse previous key %d: %w", i, err)
			}
			prevs = append(prevs, decoded)
		}
		return New(primary, prevs...)
	}

	primary, err := ParseKeyEnv(string(trimmed))
	if err != nil {
		return nil, err
	}
	defer clear(primary)
	return New(primary)
}

// ParseKeyEnv parses a 32-byte master key encoded as 64-char hex, standard
// base64 (padded or unpadded), or URL-safe base64 (padded or unpadded).
func ParseKeyEnv(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("%w: empty key", ErrInvalidKeyLength)
	}
	if len(s) == KeySize*2 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == KeySize {
			return b, nil
		}
	}
	decoders := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range decoders {
		if b, err := enc.DecodeString(s); err == nil && len(b) == KeySize {
			return b, nil
		}
	}
	return nil, fmt.Errorf("%w: expected 64-char hex or base64-encoded 32-byte key", ErrInvalidKeyLength)
}

// PrimaryKeyID returns the hex-encoded identifier of the active primary KEK.
func (v *Vault) PrimaryKeyID() string {
	return hex.EncodeToString(v.primary.id[:])
}

// SealSignerKey encrypts a tenant's Ed25519 private key using a tenant-derived
// key and tenant-bound AAD.
func (v *Vault) SealSignerKey(tenantID string, priv ed25519.PrivateKey) ([]byte, error) {
	if tenantID == "" {
		return nil, fmt.Errorf("%w: empty tenant id", ErrInvalidTenantID)
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: got %d bytes", ErrInvalidSignerKey, len(priv))
	}
	aad := signerAADPrefix + tenantID
	return v.seal(tenantID, []byte(aad), priv)
}

// OpenSignerKey decrypts and authenticates a sealed Ed25519 private key for the
// specified tenantID, trying the KEK matching the blob's keyID.
func (v *Vault) OpenSignerKey(tenantID string, sealed []byte) (ed25519.PrivateKey, error) {
	if tenantID == "" {
		return nil, fmt.Errorf("%w: empty tenant id", ErrInvalidTenantID)
	}
	aad := signerAADPrefix + tenantID
	plain, _, err := v.open(tenantID, []byte(aad), sealed)
	if err != nil {
		return nil, err
	}
	if len(plain) != ed25519.PrivateKeySize {
		clear(plain)
		return nil, fmt.Errorf("%w: decrypted length %d", ErrInvalidSignerKey, len(plain))
	}
	return ed25519.PrivateKey(plain), nil
}

// NeedsRewrap reports whether sealed is a valid v1 blob encrypted with a KEK
// other than the vault's current primary KEK.
func (v *Vault) NeedsRewrap(sealed []byte) bool {
	if len(sealed) < minBlobSize || sealed[0] != blobVersionV1 {
		return false
	}
	var id [keyIDSize]byte
	copy(id[:], sealed[1:1+keyIDSize])
	return id != v.primary.id
}

// RewrapSignerKey decrypts a sealed signer key and re-seals it under the
// current primary KEK if it was encrypted with a previous KEK. It always
// authenticates the blob before returning.
func (v *Vault) RewrapSignerKey(tenantID string, sealed []byte) ([]byte, bool, error) {
	if tenantID == "" {
		return nil, false, fmt.Errorf("%w: empty tenant id", ErrInvalidTenantID)
	}
	aad := signerAADPrefix + tenantID
	plain, keyID, err := v.open(tenantID, []byte(aad), sealed)
	if err != nil {
		return nil, false, err
	}
	defer clear(plain)
	if len(plain) != ed25519.PrivateKeySize {
		return nil, false, fmt.Errorf("%w: decrypted length %d", ErrInvalidSignerKey, len(plain))
	}
	if keyID == v.primary.id {
		cp := append([]byte(nil), sealed...)
		return cp, false, nil
	}
	rewrapped, err := v.seal(tenantID, []byte(aad), plain)
	if err != nil {
		return nil, false, err
	}
	return rewrapped, true, nil
}

// SealSecret encrypts an arbitrary tenant-scoped secret bound to both tenantID
// and purpose via authenticated associated data.
func (v *Vault) SealSecret(tenantID, purpose string, plaintext []byte) ([]byte, error) {
	if tenantID == "" {
		return nil, fmt.Errorf("%w: empty tenant id", ErrInvalidTenantID)
	}
	if purpose == "" {
		return nil, fmt.Errorf("%w: empty purpose", ErrInvalidPurpose)
	}
	aad := secretAADPrefix + tenantID + ":" + purpose
	return v.seal(tenantID, []byte(aad), plaintext)
}

// OpenSecret decrypts and authenticates a secret previously sealed with
// SealSecret for the matching tenantID and purpose.
func (v *Vault) OpenSecret(tenantID, purpose string, sealed []byte) ([]byte, error) {
	if tenantID == "" {
		return nil, fmt.Errorf("%w: empty tenant id", ErrInvalidTenantID)
	}
	if purpose == "" {
		return nil, fmt.Errorf("%w: empty purpose", ErrInvalidPurpose)
	}
	aad := secretAADPrefix + tenantID + ":" + purpose
	plain, _, err := v.open(tenantID, []byte(aad), sealed)
	if err != nil {
		return nil, err
	}
	return plain, nil
}

// RewrapSecret re-seals a tenant secret under the current primary KEK if it was
// encrypted with a previous KEK.
func (v *Vault) RewrapSecret(tenantID, purpose string, sealed []byte) ([]byte, bool, error) {
	if tenantID == "" {
		return nil, false, fmt.Errorf("%w: empty tenant id", ErrInvalidTenantID)
	}
	if purpose == "" {
		return nil, false, fmt.Errorf("%w: empty purpose", ErrInvalidPurpose)
	}
	aad := secretAADPrefix + tenantID + ":" + purpose
	plain, keyID, err := v.open(tenantID, []byte(aad), sealed)
	if err != nil {
		return nil, false, err
	}
	defer clear(plain)
	if keyID == v.primary.id {
		cp := append([]byte(nil), sealed...)
		return cp, false, nil
	}
	rewrapped, err := v.seal(tenantID, []byte(aad), plain)
	if err != nil {
		return nil, false, err
	}
	return rewrapped, true, nil
}

func (v *Vault) seal(tenantID string, aad, plaintext []byte) ([]byte, error) {
	dek, err := deriveTenantKey(v.primary.kek[:], tenantID)
	if err != nil {
		return nil, err
	}
	defer clear(dek)

	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, fmt.Errorf("vault: init aes: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("vault: init gcm: %w", err)
	}

	out := make([]byte, headerSize, headerSize+len(plaintext)+gcmTagSize)
	out[0] = blobVersionV1
	copy(out[1:1+keyIDSize], v.primary.id[:])
	nonce := out[1+keyIDSize : headerSize]
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("vault: generate nonce: %w", err)
	}
	return aead.Seal(out, nonce, plaintext, aad), nil
}

func (v *Vault) open(tenantID string, aad, sealed []byte) ([]byte, [keyIDSize]byte, error) {
	var zeroID [keyIDSize]byte
	if len(sealed) < minBlobSize {
		return nil, zeroID, fmt.Errorf("%w: truncated blob (%d bytes)", ErrInvalidCiphertext, len(sealed))
	}
	if sealed[0] != blobVersionV1 {
		return nil, zeroID, fmt.Errorf("%w: 0x%02x", ErrUnsupportedVersion, sealed[0])
	}

	var id [keyIDSize]byte
	copy(id[:], sealed[1:1+keyIDSize])
	kek, ok := v.keys[id]
	if !ok {
		return nil, zeroID, fmt.Errorf("%w: %x", ErrUnknownKeyID, id)
	}

	dek, err := deriveTenantKey(kek[:], tenantID)
	if err != nil {
		return nil, zeroID, err
	}
	defer clear(dek)

	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, zeroID, fmt.Errorf("vault: init aes: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, zeroID, fmt.Errorf("vault: init gcm: %w", err)
	}

	nonce := sealed[1+keyIDSize : headerSize]
	ciphertext := sealed[headerSize:]
	plain, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, zeroID, fmt.Errorf("%w: %v", ErrDecryptFailed, err)
	}
	return plain, id, nil
}

func makeKeyEntry(kek []byte) keyEntry {
	var e keyEntry
	copy(e.kek[:], kek)
	sum := sha256.Sum256(e.kek[:])
	copy(e.id[:], sum[:keyIDSize])
	return e
}

func deriveTenantKey(kek []byte, tenantID string) ([]byte, error) {
	dek, err := hkdf.Key(sha256.New, kek, []byte(hkdfSalt), tenantID, KeySize)
	if err != nil {
		return nil, fmt.Errorf("vault: derive tenant key: %w", err)
	}
	return dek, nil
}
