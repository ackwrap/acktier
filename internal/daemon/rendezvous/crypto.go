package rendezvous

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

const (
	// BeaconVersion is the current supported Beacon schema version.
	BeaconVersion uint8 = 1

	// RendezvousKeySize is the required length in bytes for AES-256-GCM and HMAC keys.
	RendezvousKeySize = 32

	// MaxBeaconPlaintextBytes bounds JSON beacon payloads before encryption.
	MaxBeaconPlaintextBytes = 1400

	// ReplayWindow is the maximum allowed clock skew / age for a beacon timestamp.
	ReplayWindow = 120 * time.Second

	// DefaultNonceCacheSize is the default maximum number of nonces retained by NonceCache.
	DefaultNonceCacheSize = 2048

	beaconNonceBytes = 12
)

var (
	ErrInvalidKey         = errors.New("rendezvous: key must be 32 bytes")
	ErrPayloadTooLarge    = errors.New("rendezvous: beacon payload exceeds maximum size")
	ErrInvalidCiphertext  = errors.New("rendezvous: failed to authenticate or decrypt beacon")
	ErrUnsupportedVersion = errors.New("rendezvous: unsupported beacon version")
	ErrExpiredBeacon      = errors.New("rendezvous: beacon timestamp outside replay window")
	ErrReplayBeacon       = errors.New("rendezvous: duplicate beacon nonce")
	ErrMissingNonce       = errors.New("rendezvous: beacon missing nonce")
)

// HourSlot converts a timestamp to its UTC hourly slot index.
func HourSlot(t time.Time) int64 {
	return t.UTC().Unix() / 3600
}

// ChannelTag derives a 32-character hex anonymous channel tag for the given key and UTC hour slot.
func ChannelTag(rendezvousKey []byte, hourSlot int64) string {
	mac := hmac.New(sha256.New, rendezvousKey)
	fmt.Fprintf(mac, "acktier-rdv-tag-v1:%d", hourSlot)
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum[:16])
}

// TopicForHour returns the MQTT topic path for the given rendezvous key and UTC hour slot.
func TopicForHour(rendezvousKey []byte, hourSlot int64) string {
	return "acktier/v1/" + ChannelTag(rendezvousKey, hourSlot)
}

type nonceRecord struct {
	nonce   string
	expires time.Time
}

// NonceCache is a bounded, concurrency-safe anti-replay cache for beacon nonces.
type NonceCache struct {
	mu      sync.Mutex
	maxSize int
	seen    map[string]time.Time
	order   []nonceRecord
}

// NewNonceCache creates a NonceCache with at most maxSize entries (defaults to DefaultNonceCacheSize).
func NewNonceCache(maxSize int) *NonceCache {
	if maxSize <= 0 {
		maxSize = DefaultNonceCacheSize
	}
	return &NonceCache{
		maxSize: maxSize,
		seen:    make(map[string]time.Time, min(maxSize, 256)),
		order:   make([]nonceRecord, 0, min(maxSize, 256)),
	}
}

// CheckAndRecord records nonce if not already present and unexpired.
// It returns true if the nonce is new, or false if it is a replay.
func (c *NonceCache) CheckAndRecord(nonce string, now time.Time, ttl time.Duration) bool {
	if nonce == "" {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	if ttl <= 0 {
		ttl = 2 * ReplayWindow
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.evictExpiredLocked(now)

	if exp, ok := c.seen[nonce]; ok && !now.After(exp) {
		return false
	}

	for len(c.seen) >= c.maxSize && len(c.order) > 0 {
		oldest := c.order[0]
		c.order[0] = nonceRecord{}
		c.order = c.order[1:]
		if curExp, ok := c.seen[oldest.nonce]; ok && curExp.Equal(oldest.expires) {
			delete(c.seen, oldest.nonce)
		}
	}

	exp := now.Add(ttl)
	c.seen[nonce] = exp
	c.order = append(c.order, nonceRecord{nonce: nonce, expires: exp})

	// Compact order slice if stale superseded entries accumulate.
	if len(c.order) > c.maxSize*2 {
		c.compactOrderLocked()
	}

	return true
}

// Len returns the current number of tracked nonces.
func (c *NonceCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.seen)
}

func (c *NonceCache) evictExpiredLocked(now time.Time) {
	drop := 0
	for drop < len(c.order) {
		rec := c.order[drop]
		if !now.After(rec.expires) {
			break
		}
		if curExp, ok := c.seen[rec.nonce]; ok && curExp.Equal(rec.expires) {
			delete(c.seen, rec.nonce)
		}
		c.order[drop] = nonceRecord{}
		drop++
	}
	if drop > 0 {
		c.order = c.order[drop:]
		if len(c.order) == 0 {
			c.order = c.order[:0]
		}
	}
}

func (c *NonceCache) compactOrderLocked() {
	dst := c.order[:0]
	for _, rec := range c.order {
		if curExp, ok := c.seen[rec.nonce]; ok && curExp.Equal(rec.expires) {
			dst = append(dst, rec)
		}
	}
	for i := len(dst); i < len(c.order); i++ {
		c.order[i] = nonceRecord{}
	}
	c.order = dst
}

func newBeaconNonce() (string, error) {
	var raw [beaconNonceBytes]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

// SealBeacon serializes and encrypts a Beacon with AES-256-GCM bound to the hourly topic as AAD.
func SealBeacon(rendezvousKey []byte, b Beacon, now time.Time) (topic string, sealed []byte, err error) {
	if len(rendezvousKey) != RendezvousKeySize {
		return "", nil, ErrInvalidKey
	}
	if now.IsZero() {
		now = time.Now()
	}

	b.Version = BeaconVersion
	if b.Timestamp == 0 {
		b.Timestamp = now.Unix()
	}
	if b.Nonce == "" {
		nonce, err := newBeaconNonce()
		if err != nil {
			return "", nil, fmt.Errorf("rendezvous: generate nonce: %w", err)
		}
		b.Nonce = nonce
	}

	plain, err := json.Marshal(b)
	// Both lists are optional, ordered hints. Keep the enrollment fields and
	// at least one endpoint ahead of additional topology or endpoint entries.
	for err == nil && len(plain) > MaxBeaconPlaintextBytes && (len(b.Links) > 0 || len(b.Endpoints) > 1) {
		if len(b.Endpoints) > 1 && len(b.Endpoints) > len(b.Links) {
			b.Endpoints = b.Endpoints[:len(b.Endpoints)-1]
		} else {
			b.Links = b.Links[:len(b.Links)-1]
		}
		plain, err = json.Marshal(b)
	}
	if err != nil {
		return "", nil, fmt.Errorf("rendezvous: marshal beacon: %w", err)
	}
	if len(plain) > MaxBeaconPlaintextBytes {
		return "", nil, ErrPayloadTooLarge
	}

	block, err := aes.NewCipher(rendezvousKey)
	if err != nil {
		return "", nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", nil, err
	}

	iv := make([]byte, aead.NonceSize(), aead.NonceSize()+len(plain)+aead.Overhead())
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return "", nil, fmt.Errorf("rendezvous: generate iv: %w", err)
	}

	topic = TopicForHour(rendezvousKey, HourSlot(now))
	sealed = aead.Seal(iv, iv, plain, []byte(topic))
	return topic, sealed, nil
}

// OpenBeacon decrypts, authenticates, validates freshness, and checks anti-replay for a sealed beacon.
func OpenBeacon(rendezvousKey []byte, topic string, sealed []byte, now time.Time, seen *NonceCache) (Beacon, error) {
	var zero Beacon
	if len(rendezvousKey) != RendezvousKeySize {
		return zero, ErrInvalidKey
	}
	if now.IsZero() {
		now = time.Now()
	}

	block, err := aes.NewCipher(rendezvousKey)
	if err != nil {
		return zero, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return zero, err
	}

	minLen := aead.NonceSize() + aead.Overhead()
	maxLen := minLen + MaxBeaconPlaintextBytes
	if len(sealed) < minLen {
		return zero, ErrInvalidCiphertext
	}
	if len(sealed) > maxLen {
		return zero, ErrPayloadTooLarge
	}

	iv := sealed[:aead.NonceSize()]
	ciphertext := sealed[aead.NonceSize():]

	plain, err := aead.Open(nil, iv, ciphertext, []byte(topic))
	if err != nil {
		return zero, ErrInvalidCiphertext
	}
	if len(plain) > MaxBeaconPlaintextBytes {
		return zero, ErrPayloadTooLarge
	}

	var b Beacon
	if err := json.Unmarshal(plain, &b); err != nil {
		return zero, fmt.Errorf("rendezvous: unmarshal beacon: %w", err)
	}
	if b.Version != BeaconVersion {
		return zero, ErrUnsupportedVersion
	}
	if b.Nonce == "" {
		return zero, ErrMissingNonce
	}

	skew := now.Unix() - b.Timestamp
	if skew < 0 {
		skew = -skew
	}
	if skew > int64(ReplayWindow/time.Second) {
		return zero, ErrExpiredBeacon
	}

	if seen != nil {
		if !seen.CheckAndRecord(b.Nonce, now, 2*ReplayWindow) {
			return zero, ErrReplayBeacon
		}
	}

	return b, nil
}
