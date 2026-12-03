package owner

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
)

const enrollmentTrustMarker = ".trust1."

// EnrollmentTrustSuffix packages the public pin for a center-managed code.
// The recipient obtains the complete code from the administrator out of band.
func EnrollmentTrustSuffix(trust Trust) (string, error) {
	if err := trust.Validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(trust)
	if err != nil {
		return "", err
	}
	if len(raw) > MaxTrust {
		return "", errors.New("enrollment trust is too large")
	}
	return enrollmentTrustMarker + base64.RawURLEncoding.EncodeToString(raw), nil
}

// SplitEnrollmentCode separates the registration secret from the optional
// administrator-provided trust. Plain legacy and trusted-node codes are unchanged.
func SplitEnrollmentCode(code string) (string, *Trust, error) {
	secret, encoded, bundled := strings.Cut(strings.TrimSpace(code), enrollmentTrustMarker)
	if !bundled {
		return secret, nil, nil
	}
	invalid := errors.New("invalid managed enrollment code")
	if key, ok := strings.CutPrefix(secret, "ackkey-"); !ok || key == "" || len(encoded) > base64.RawURLEncoding.EncodedLen(MaxTrust) {
		return "", nil, invalid
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return "", nil, invalid
	}
	trust, err := DecodeTrust(raw)
	if err != nil {
		return "", nil, invalid
	}
	return secret, &trust, nil
}
