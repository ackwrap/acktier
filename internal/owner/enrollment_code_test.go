package owner

import (
	"crypto/ed25519"
	"testing"
)

func TestManagedEnrollmentCodeCarriesPublicTrust(t *testing.T) {
	public, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pin := NewTrust(public, 8)
	const secret = "ackkey-fixture"
	suffix, err := EnrollmentTrustSuffix(pin)
	if err != nil {
		t.Fatal(err)
	}
	raw, got, err := SplitEnrollmentCode("  " + secret + suffix + "  ")
	if err != nil || raw != secret || got == nil || *got != pin {
		t.Fatalf("decode managed enrollment trust: %v", err)
	}
	if raw, got, err := SplitEnrollmentCode(secret); err != nil || raw != secret || got != nil {
		t.Fatalf("legacy enrollment code was changed: %v", err)
	}
	if _, _, err := SplitEnrollmentCode(secret + enrollmentTrustMarker + "invalid!"); err == nil {
		t.Fatal("accepted an invalid enrollment trust document")
	}
}
