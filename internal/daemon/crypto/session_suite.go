package crypto

import (
	"crypto/cipher"
	"crypto/fips140"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"runtime"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/sys/cpu"
)

// These strings are inside the existing encrypted handshake proofs. The
// preference and the selected suite cannot be edited by the coordinator.
const (
	offerAES     = "ACKTIER-HS-INIT-V2:A,C"
	offerChaCha  = "ACKTIER-HS-INIT-V2:C,A"
	offerAESOnly = "ACKTIER-HS-INIT-V2:A"
	ackAES       = "ACKTIER-HS-ACK-V2:A"
	ackChaCha    = "ACKTIER-HS-ACK-V2:C"
)

func fastAESGCM() bool {
	switch runtime.GOARCH {
	case "amd64":
		return cpu.X86.HasAES && cpu.X86.HasPCLMULQDQ
	case "arm64":
		return cpu.ARM64.HasAES && cpu.ARM64.HasPMULL
	case "s390x":
		return cpu.S390X.HasAESGCM
	case "ppc64", "ppc64le":
		return cpu.PPC64.IsPOWER8
	}
	return false
}

func chooseSessionSuite(offer string, preferChaCha bool) (string, error) {
	switch offer {
	case handshakeInitLabel:
		return handshakeAckLabel, nil
	case offerAESOnly:
		return ackAES, nil
	case offerAES, offerChaCha:
		if !fips140.Enabled() && (preferChaCha || offer == offerChaCha) {
			return ackChaCha, nil
		}
		return ackAES, nil
	default:
		return "", errors.New("crypto: unknown authenticated session offer")
	}
}

func sessionAEAD(key [32]byte, suite string) (cipher.AEAD, error) {
	switch suite {
	case handshakeAckLabel:
		return newAESGCM(key)
	case ackAES, ackChaCha:
		sessionKey, err := hkdf.Key(sha256.New, key[:], nil, suite, 32)
		if err != nil {
			return nil, err
		}
		if suite == ackChaCha {
			return chacha20poly1305.New(sessionKey)
		}
		return newAESGCM([32]byte(sessionKey))
	default:
		return nil, errors.New("crypto: unknown authenticated session suite")
	}
}
