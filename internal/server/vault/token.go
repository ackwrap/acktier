package vault

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
)

const (
	// MaxTenantIDLen is the maximum allowed length of a tenant identifier.
	MaxTenantIDLen = 63

	tenantTokenPrefix    = "ntok_"
	tenantTokenRandBytes = 32
	minTokenSecretHexLen = 32
)

// ValidateTenantID checks that id is a valid tenant identifier: lowercase ASCII
// letters, digits, and hyphens, starting and ending with an alphanumeric
// character. Also accept IDs persisted by the first platform-store format.
func ValidateTenantID(id string) error {
	if len(id) == 0 || len(id) > MaxTenantIDLen {
		return fmt.Errorf("%w: length must be 1..%d", ErrInvalidTenantID, MaxTenantIDLen)
	}
	if !isLowerAlnum(id[0]) || !isLowerAlnum(id[len(id)-1]) {
		return fmt.Errorf("%w: must start and end with lowercase alphanumeric", ErrInvalidTenantID)
	}
	if suffix, ok := strings.CutPrefix(id, "t_"); ok && len(suffix) == 12 &&
		isHexString(suffix) && suffix == strings.ToLower(suffix) {
		return nil
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !isLowerAlnum(c) && c != '-' {
			return fmt.Errorf("%w: invalid character %q", ErrInvalidTenantID, c)
		}
	}
	return nil
}

// GenerateTenantToken creates a tenant-tagged opaque node token of the form
// "ntok_<tenantID>_<64-char-random-hex>".
func GenerateTenantToken(tenantID string) (string, error) {
	if err := ValidateTenantID(tenantID); err != nil {
		return "", err
	}
	var raw [tenantTokenRandBytes]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return "", fmt.Errorf("vault: generate tenant token: %w", err)
	}
	return tenantTokenPrefix + tenantID + "_" + hex.EncodeToString(raw[:]), nil
}

// ParseTenantToken parses a tenant-tagged opaque node token of the form
// "ntok_<tenantID>_<secret>". Legacy untagged tokens or malformed strings
// return ("", false) so callers can cleanly fall back to the default tenant.
func ParseTenantToken(token string) (tenantID string, ok bool) {
	rest, hasPrefix := strings.CutPrefix(token, tenantTokenPrefix)
	if !hasPrefix {
		return "", false
	}
	sep := strings.LastIndexByte(rest, '_')
	if sep < 0 {
		return "", false
	}
	tid, secret := rest[:sep], rest[sep+1:]
	if err := ValidateTenantID(tid); err != nil {
		return "", false
	}
	if len(secret) < minTokenSecretHexLen || !isHexString(secret) {
		return "", false
	}
	return tid, true
}

func isLowerAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isLowerHex := c >= 'a' && c <= 'f'
		isUpperHex := c >= 'A' && c <= 'F'
		if !isDigit && !isLowerHex && !isUpperHex {
			return false
		}
	}
	return true
}
