package localapi

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

// RestartProof authorizes only this instance and this exact set of options.
// A shared IPC listener must not treat socket access as authority to change
// the startup configuration of a privileged service.
func RestartProof(token, instance, options string) string {
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte("acktierd restart\x00" + instance + "\x00" + options))
	return hex.EncodeToString(mac.Sum(nil))
}

type RestartRequest struct {
	Options string `json:"options,omitempty"`
	Proof   string `json:"proof,omitempty"`
}
