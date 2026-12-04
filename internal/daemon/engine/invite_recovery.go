package engine

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"

	"github.com/ackwrap/acktier/pkg/types"
)

// Derive a stable, per-code secret without sending the machine private key or
// relying on the public identifiers in the registration request.
func inviteRecovery(machine types.PrivateKey, key string) string {
	mac := hmac.New(sha256.New, machine[:])
	_, _ = mac.Write([]byte("AckTier invite recovery v1\x00"))
	_, _ = mac.Write([]byte(key))
	return hex.EncodeToString(mac.Sum(nil))
}
