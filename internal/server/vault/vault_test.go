package vault

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/ackwrap/acktier/internal/secfile"
)

func mustRandomKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, KeySize)
	if _, err := rand.Read(k); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return k
}

func TestConcurrentFirstOpenUsesOneMasterKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys", "master")
	const count = 12
	start := make(chan struct{})
	var wg sync.WaitGroup
	ids := make([]string, count)
	for i := range ids {
		wg.Go(func() {
			<-start
			v, err := LoadOrCreateFile(path)
			if err != nil {
				t.Errorf("first open: %v", err)
				return
			}
			ids[i] = v.PrimaryKeyID()
		})
	}
	close(start)
	wg.Wait()
	v, err := LoadOrCreateFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if id != v.PrimaryKeyID() {
			t.Fatal("an opener used a key other than the durable master key")
		}
	}
}

func TestSealOpenSignerKeyRoundTrip(t *testing.T) {
	v, err := New(mustRandomKey(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	sealed1, err := v.SealSignerKey("tenant-a", priv)
	if err != nil {
		t.Fatalf("SealSignerKey 1: %v", err)
	}
	sealed2, err := v.SealSignerKey("tenant-a", priv)
	if err != nil {
		t.Fatalf("SealSignerKey 2: %v", err)
	}
	if bytes.Equal(sealed1, sealed2) {
		t.Fatal("two seals of identical plaintext produced identical ciphertext (nonce reuse)")
	}
	if v.NeedsRewrap(sealed1) {
		t.Fatal("freshly sealed blob should not need rewrap")
	}

	got, err := v.OpenSignerKey("tenant-a", sealed1)
	if err != nil {
		t.Fatalf("OpenSignerKey: %v", err)
	}
	if !bytes.Equal(got, priv) {
		t.Fatal("recovered private key does not match original")
	}

	msg := []byte("acktier-policy-payload-v1")
	sig := ed25519.Sign(got, msg)
	if !ed25519.Verify(pub, msg, sig) {
		t.Fatal("signature produced by recovered key failed verification")
	}
}

func TestCrossTenantAndCrossPurposeAADIsolation(t *testing.T) {
	v, err := New(mustRandomKey(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	sealed, err := v.SealSignerKey("tenant-a", priv)
	if err != nil {
		t.Fatalf("SealSignerKey: %v", err)
	}

	if _, err := v.OpenSignerKey("tenant-b", sealed); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed opening tenant-a blob as tenant-b, got %v", err)
	}
	if _, err := v.OpenSecret("tenant-a", "signer", sealed); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed opening signer blob via OpenSecret, got %v", err)
	}

	// Secret round-trip & isolation across tenant and purpose.
	secretPlain := []byte("cf-api-token-super-secret")
	sealedSecret, err := v.SealSecret("tenant-a", "cftunnel", secretPlain)
	if err != nil {
		t.Fatalf("SealSecret: %v", err)
	}
	gotSecret, err := v.OpenSecret("tenant-a", "cftunnel", sealedSecret)
	if err != nil {
		t.Fatalf("OpenSecret: %v", err)
	}
	if !bytes.Equal(gotSecret, secretPlain) {
		t.Fatalf("OpenSecret mismatch: got %q want %q", gotSecret, secretPlain)
	}
	if _, err := v.OpenSecret("tenant-b", "cftunnel", sealedSecret); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed for wrong tenant, got %v", err)
	}
	if _, err := v.OpenSecret("tenant-a", "webhook", sealedSecret); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed for wrong purpose, got %v", err)
	}

	// Secret with 64-byte payload still cannot be opened as a signer key.
	sealed64, err := v.SealSecret("tenant-a", "webhook", priv)
	if err != nil {
		t.Fatalf("SealSecret 64B: %v", err)
	}
	if _, err := v.OpenSignerKey("tenant-a", sealed64); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed opening secret blob via OpenSignerKey, got %v", err)
	}
}

func TestBitFlipTamperDetection(t *testing.T) {
	v, err := New(mustRandomKey(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	sealed, err := v.SealSignerKey("acme", priv)
	if err != nil {
		t.Fatalf("SealSignerKey: %v", err)
	}

	// Flip every single byte across version, keyID, nonce, ciphertext, and GCM tag.
	for i := range sealed {
		tampered := append([]byte(nil), sealed...)
		tampered[i] ^= 0x01
		if _, err := v.OpenSignerKey("acme", tampered); err == nil {
			t.Fatalf("tampered byte at index %d unexpectedly decrypted", i)
		}
	}

	// Truncated blobs must fail cleanly.
	for _, n := range []int{0, 1, headerSize - 1, minBlobSize - 1} {
		if _, err := v.OpenSignerKey("acme", sealed[:n]); !errors.Is(err, ErrInvalidCiphertext) {
			t.Fatalf("truncated blob len=%d: expected ErrInvalidCiphertext, got %v", n, err)
		}
	}
}

func TestMultiKEKRotationAndRewrap(t *testing.T) {
	oldKey := mustRandomKey(t)
	newKey := mustRandomKey(t)

	vOld, err := New(oldKey)
	if err != nil {
		t.Fatalf("New(oldKey): %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	oldBlob, err := vOld.SealSignerKey("tenant-rot", priv)
	if err != nil {
		t.Fatalf("SealSignerKey(old): %v", err)
	}
	if vOld.NeedsRewrap(oldBlob) {
		t.Fatal("vOld should not need rewrap for its own blob")
	}

	// Phase 1: dual-key vault (new primary + old previous).
	vDual, err := New(newKey, oldKey)
	if err != nil {
		t.Fatalf("New(newKey, oldKey): %v", err)
	}
	if !vDual.NeedsRewrap(oldBlob) {
		t.Fatal("vDual should report NeedsRewrap == true for oldBlob")
	}
	openedOld, err := vDual.OpenSignerKey("tenant-rot", oldBlob)
	if err != nil {
		t.Fatalf("vDual.OpenSignerKey(oldBlob): %v", err)
	}
	if !bytes.Equal(openedOld, priv) {
		t.Fatal("vDual recovered wrong key from oldBlob")
	}

	// Rewrap upgrades to newKey.
	newBlob, changed, err := vDual.RewrapSignerKey("tenant-rot", oldBlob)
	if err != nil {
		t.Fatalf("RewrapSignerKey: %v", err)
	}
	if !changed {
		t.Fatal("expected changed == true when rewrapping oldBlob")
	}
	if vDual.NeedsRewrap(newBlob) {
		t.Fatal("vDual should report NeedsRewrap == false for upgraded blob")
	}

	// Second rewrap is a verified no-op.
	sameBlob, changed2, err := vDual.RewrapSignerKey("tenant-rot", newBlob)
	if err != nil {
		t.Fatalf("RewrapSignerKey (no-op): %v", err)
	}
	if changed2 {
		t.Fatal("expected changed == false for already-current blob")
	}
	if !bytes.Equal(sameBlob, newBlob) {
		t.Fatal("no-op rewrap should return identical bytes")
	}

	// Rewrap must still reject wrong-tenant or tampered blobs even if header matches primary.
	if _, _, err := vDual.RewrapSignerKey("wrong-tenant", newBlob); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on wrong-tenant rewrap, got %v", err)
	}
	tampered := append([]byte(nil), newBlob...)
	tampered[len(tampered)-1] ^= 0xff
	if _, _, err := vDual.RewrapSignerKey("tenant-rot", tampered); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on tampered rewrap, got %v", err)
	}

	// Phase 2: drop oldKey; new-only vault opens upgraded blob and rejects oldBlob.
	vNew, err := New(newKey)
	if err != nil {
		t.Fatalf("New(newKey): %v", err)
	}
	recovered, err := vNew.OpenSignerKey("tenant-rot", newBlob)
	if err != nil {
		t.Fatalf("vNew.OpenSignerKey(newBlob): %v", err)
	}
	sig := ed25519.Sign(recovered, []byte("post-rotation"))
	if !ed25519.Verify(pub, []byte("post-rotation"), sig) {
		t.Fatal("signature failed after rotation")
	}
	if _, err := vNew.OpenSignerKey("tenant-rot", oldBlob); !errors.Is(err, ErrUnknownKeyID) {
		t.Fatalf("expected ErrUnknownKeyID for oldBlob on vNew, got %v", err)
	}

	// Also verify RewrapSecret.
	oldSecret, err := vOld.SealSecret("tenant-rot", "webhook", []byte("hook-secret"))
	if err != nil {
		t.Fatalf("SealSecret(old): %v", err)
	}
	newSecret, secChanged, err := vDual.RewrapSecret("tenant-rot", "webhook", oldSecret)
	if err != nil || !secChanged {
		t.Fatalf("RewrapSecret: changed=%v err=%v", secChanged, err)
	}
	plainSecret, err := vNew.OpenSecret("tenant-rot", "webhook", newSecret)
	if err != nil || string(plainSecret) != "hook-secret" {
		t.Fatalf("OpenSecret after rotation: got %q err=%v", plainSecret, err)
	}
}

func TestLoadOrCreateFilePersistenceAndPermissions(t *testing.T) {
	// Ephemeral vault when path == "".
	ephem1, err := LoadOrCreateFile("")
	if err != nil {
		t.Fatalf("LoadOrCreateFile ephemeral 1: %v", err)
	}
	ephem2, err := LoadOrCreateFile("")
	if err != nil {
		t.Fatalf("LoadOrCreateFile ephemeral 2: %v", err)
	}
	if ephem1.PrimaryKeyID() == ephem2.PrimaryKeyID() {
		t.Fatal("two ephemeral vaults unexpectedly shared primary key id")
	}

	// Persistent creation & reload.
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "nested", "master.key")

	v1, err := LoadOrCreateFile(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateFile create: %v", err)
	}
	fi, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat created key file: %v", err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected file mode 0600, got %#o", fi.Mode().Perm())
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	sealed, err := v1.SealSignerKey("default", priv)
	if err != nil {
		t.Fatalf("SealSignerKey: %v", err)
	}

	v2, err := LoadOrCreateFile(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateFile reload: %v", err)
	}
	if v1.PrimaryKeyID() != v2.PrimaryKeyID() {
		t.Fatalf("reloaded key id mismatch: %s != %s", v1.PrimaryKeyID(), v2.PrimaryKeyID())
	}
	got, err := v2.OpenSignerKey("default", sealed)
	if err != nil {
		t.Fatalf("OpenSignerKey after reload: %v", err)
	}
	if !bytes.Equal(got, priv) {
		t.Fatal("reloaded vault failed to recover exact signer key")
	}

	// Raw hex key file loading.
	rawKey := mustRandomKey(t)
	rawPath := filepath.Join(dir, "raw.key")
	if err := secfile.WriteNewPrivate(rawPath, []byte(hex.EncodeToString(rawKey)+"\n")); err != nil {
		t.Fatalf("write raw key: %v", err)
	}
	vRaw, err := LoadOrCreateFile(rawPath)
	if err != nil {
		t.Fatalf("LoadOrCreateFile raw hex: %v", err)
	}
	vDirect, _ := New(rawKey)
	if vRaw.PrimaryKeyID() != vDirect.PrimaryKeyID() {
		t.Fatal("raw hex file did not match direct key")
	}

	// JSON keyring file with previous key.
	prevKey := mustRandomKey(t)
	rotPath := filepath.Join(dir, "rotated.json")
	rotJSON := `{"version":1,"primary":"` + base64.StdEncoding.EncodeToString(rawKey) + `","previous":["` + hex.EncodeToString(prevKey) + `"]}`
	if err := secfile.WriteNewPrivate(rotPath, []byte(rotJSON)); err != nil {
		t.Fatalf("write rotated json: %v", err)
	}
	vPrev, _ := New(prevKey)
	oldSealed, err := vPrev.SealSignerKey("default", priv)
	if err != nil {
		t.Fatalf("SealSignerKey(prev): %v", err)
	}
	vRot, err := LoadOrCreateFile(rotPath)
	if err != nil {
		t.Fatalf("LoadOrCreateFile rotated json: %v", err)
	}
	if _, err := vRot.OpenSignerKey("default", oldSealed); err != nil {
		t.Fatalf("rotated JSON vault failed to open previous-key blob: %v", err)
	}
}

func TestParseKeyEnv(t *testing.T) {
	want := mustRandomKey(t)
	// Guarantee bytes include values that produce '+'/'/' in std base64 and '-'/'_' in url base64.
	want[0] = 0xfb
	want[1] = 0xff

	cases := []struct {
		name string
		raw  string
	}{
		{"hex-lower", hex.EncodeToString(want)},
		{"hex-upper-padded-ws", "  " + strings.ToUpper(hex.EncodeToString(want)) + "\n"},
		{"base64-std", base64.StdEncoding.EncodeToString(want)},
		{"base64-raw-std", base64.RawStdEncoding.EncodeToString(want)},
		{"base64-url", base64.URLEncoding.EncodeToString(want)},
		{"base64-raw-url", base64.RawURLEncoding.EncodeToString(want)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseKeyEnv(tc.raw)
			if err != nil {
				t.Fatalf("ParseKeyEnv(%s): %v", tc.name, err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("ParseKeyEnv(%s): decoded key mismatch", tc.name)
			}
		})
	}

	invalid := []string{
		"",
		"   ",
		"deadbeef",
		strings.Repeat("zz", 32),
		base64.StdEncoding.EncodeToString(want[:16]),
		base64.StdEncoding.EncodeToString(append(want, 0x01)),
	}
	for _, raw := range invalid {
		if _, err := ParseKeyEnv(raw); !errors.Is(err, ErrInvalidKeyLength) {
			t.Fatalf("ParseKeyEnv(%q): expected ErrInvalidKeyLength, got %v", raw, err)
		}
	}
}

func TestInputValidationAndDefensiveCopyAndConcurrency(t *testing.T) {
	if _, err := New(make([]byte, 16)); !errors.Is(err, ErrInvalidKeyLength) {
		t.Fatalf("expected ErrInvalidKeyLength for short primary, got %v", err)
	}
	if _, err := New(mustRandomKey(t), make([]byte, 31)); !errors.Is(err, ErrInvalidKeyLength) {
		t.Fatalf("expected ErrInvalidKeyLength for short previous, got %v", err)
	}

	k := mustRandomKey(t)
	v, err := New(k)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Mutating caller slice must not corrupt Vault.
	kCopy := append([]byte(nil), k...)
	for i := range k {
		k[i] ^= 0xff
	}
	vRef, _ := New(kCopy)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	sealed, err := v.SealSignerKey("acme", priv)
	if err != nil {
		t.Fatalf("SealSignerKey: %v", err)
	}
	if _, err := vRef.OpenSignerKey("acme", sealed); err != nil {
		t.Fatalf("caller slice mutation affected vault key: %v", err)
	}

	// Input validation.
	if _, err := v.SealSignerKey("", priv); !errors.Is(err, ErrInvalidTenantID) {
		t.Fatalf("expected ErrInvalidTenantID, got %v", err)
	}
	if _, err := v.SealSignerKey("acme", priv[:32]); !errors.Is(err, ErrInvalidSignerKey) {
		t.Fatalf("expected ErrInvalidSignerKey, got %v", err)
	}
	if _, err := v.OpenSignerKey("", sealed); !errors.Is(err, ErrInvalidTenantID) {
		t.Fatalf("expected ErrInvalidTenantID, got %v", err)
	}
	if _, err := v.SealSecret("", "p", []byte("x")); !errors.Is(err, ErrInvalidTenantID) {
		t.Fatalf("expected ErrInvalidTenantID, got %v", err)
	}
	if _, err := v.SealSecret("acme", "", []byte("x")); !errors.Is(err, ErrInvalidPurpose) {
		t.Fatalf("expected ErrInvalidPurpose, got %v", err)
	}

	// Concurrent seal/open race check.
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			tid := "tenant-a"
			if idx%2 == 1 {
				tid = "tenant-b"
			}
			for range 25 {
				blob, err := v.SealSignerKey(tid, priv)
				if err != nil {
					t.Errorf("concurrent SealSignerKey: %v", err)
					return
				}
				got, err := v.OpenSignerKey(tid, blob)
				if err != nil || !bytes.Equal(got, priv) {
					t.Errorf("concurrent OpenSignerKey: err=%v", err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestValidateTenantID(t *testing.T) {
	valid := []string{
		"default",
		"a",
		"0",
		"a1",
		"acme-prod-01",
		strings.Repeat("a", MaxTenantIDLen),
	}
	for _, id := range valid {
		if err := ValidateTenantID(id); err != nil {
			t.Errorf("ValidateTenantID(%q) unexpected error: %v", id, err)
		}
	}

	invalid := []string{
		"",
		"-",
		"-acme",
		"acme-",
		"Acme",
		"tenant_a",
		"tenant.a",
		"tenant a",
		"tenant/a",
		"租户",
		strings.Repeat("a", MaxTenantIDLen+1),
	}
	for _, id := range invalid {
		if err := ValidateTenantID(id); !errors.Is(err, ErrInvalidTenantID) {
			t.Errorf("ValidateTenantID(%q) expected ErrInvalidTenantID, got %v", id, err)
		}
	}
}

func TestTenantTokenGenerateAndParse(t *testing.T) {
	for _, tid := range []string{"default", "a", "acme-prod-1", "t_0123456789ab", strings.Repeat("z", MaxTenantIDLen)} {
		tok1, err := GenerateTenantToken(tid)
		if err != nil {
			t.Fatalf("GenerateTenantToken(%q): %v", tid, err)
		}
		tok2, err := GenerateTenantToken(tid)
		if err != nil {
			t.Fatalf("GenerateTenantToken(%q) 2: %v", tid, err)
		}
		if tok1 == tok2 {
			t.Fatalf("GenerateTenantToken(%q) returned duplicate tokens", tid)
		}
		wantPrefix := "ntok_" + tid + "_"
		if !strings.HasPrefix(tok1, wantPrefix) {
			t.Fatalf("token %q missing prefix %q", tok1, wantPrefix)
		}
		secret := strings.TrimPrefix(tok1, wantPrefix)
		if len(secret) != 64 {
			t.Fatalf("expected 64-char hex secret, got %d chars", len(secret))
		}
		gotTID, ok := ParseTenantToken(tok1)
		if !ok || gotTID != tid {
			t.Fatalf("ParseTenantToken(%q) = (%q, %v), want (%q, true)", tok1, gotTID, ok, tid)
		}
	}

	if _, err := GenerateTenantToken("Bad_Tenant"); !errors.Is(err, ErrInvalidTenantID) {
		t.Fatalf("expected ErrInvalidTenantID, got %v", err)
	}

	// Minimum 32 hex chars secret is accepted.
	if tid, ok := ParseTenantToken("ntok_acme_" + strings.Repeat("a", 32)); !ok || tid != "acme" {
		t.Fatalf("expected 32-hex secret to parse, got (%q, %v)", tid, ok)
	}

	// Legacy untagged & malformed tokens must return ("", false).
	reject := []string{
		"",
		"legacy-opaque-token-1234567890abcdef1234567890abcdef",
		strings.Repeat("a", 64),
		"ntok_",
		"ntok__",
		"ntok__" + strings.Repeat("a", 64),
		"ntok_acme_",
		"ntok_acme_" + strings.Repeat("a", 31),       // secret too short
		"ntok_acme_" + strings.Repeat("g", 64),       // non-hex secret
		"ntok_acme_extra_" + strings.Repeat("a", 64), // extra underscore
		"ntok_-acme_" + strings.Repeat("a", 64),      // invalid tenant id
		"ntok_acme-_" + strings.Repeat("a", 64),      // invalid tenant id
		"ntok_ACME_" + strings.Repeat("a", 64),       // uppercase tenant id
		"ntok_" + strings.Repeat("a", MaxTenantIDLen+1) + "_" + strings.Repeat("b", 64),
		"NTOK_acme_" + strings.Repeat("a", 64),
		"ntok_acme_" + strings.Repeat("a", 63) + " ",
	}
	for _, tok := range reject {
		if tid, ok := ParseTenantToken(tok); ok || tid != "" {
			t.Errorf("ParseTenantToken(%q) = (%q, %v), want (\"\", false)", tok, tid, ok)
		}
	}
}

func FuzzParseTenantToken(f *testing.F) {
	f.Add("ntok_default_" + strings.Repeat("0a", 32))
	f.Add("ntok_acme-1_" + strings.Repeat("ff", 16))
	f.Add("legacytoken")
	f.Add("ntok__")
	f.Add("ntok_a_b_c")

	f.Fuzz(func(t *testing.T, tok string) {
		tid, ok := ParseTenantToken(tok)
		if !ok {
			if tid != "" {
				t.Fatalf("non-empty tenantID %q when ok == false", tid)
			}
			return
		}
		if err := ValidateTenantID(tid); err != nil {
			t.Fatalf("ParseTenantToken returned invalid tenantID %q: %v", tid, err)
		}
		prefix := "ntok_" + tid + "_"
		if !strings.HasPrefix(tok, prefix) {
			t.Fatalf("parsed token %q missing prefix %q", tok, prefix)
		}
		secret := strings.TrimPrefix(tok, prefix)
		if len(secret) < minTokenSecretHexLen {
			t.Fatalf("parsed token %q had short secret len=%d", tok, len(secret))
		}
	})
}
