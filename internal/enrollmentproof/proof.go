package enrollmentproof

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"

	"github.com/ackwrap/acktier/pkg/types"
)

const ChallengePath = "/api/v1/node/register/challenge"

// MAC binds the request to the challenge and to possession of both device
// private keys. The caller supplies the two X25519 shared secrets in order.
func MAC(req types.RegisterRequest, machineSecret, nodeSecret [types.KeySize]byte) ([]byte, error) {
	proof := *req.KeylessProof
	proof.MAC = nil
	req.KeylessProof = &proof
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, machineSecret[:])
	_, _ = mac.Write([]byte("AckTier keyless registration v1\x00"))
	_, _ = mac.Write(nodeSecret[:])
	_, _ = mac.Write(body)
	return mac.Sum(nil), nil
}
