package trustednode

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/types"
)

type renewalTestCenter struct {
	active      types.OwnerAuthorization
	attempts    []types.OwnerAuthorization
	dropRequest bool
	dropReply   bool
}

func (c *renewalTestCenter) GetOwnerAuthorization(context.Context) (*types.OwnerAuthorization, error) {
	return &c.active, nil
}

func (c *renewalTestCenter) PublishOwnerAuthorization(_ context.Context, env types.OwnerAuthorization) (uint64, error) {
	c.attempts = append(c.attempts, env)
	if c.dropRequest {
		c.dropRequest = false
		return 0, io.ErrUnexpectedEOF
	}
	c.active = env
	if c.dropReply {
		c.dropReply = false
		return 0, io.ErrUnexpectedEOF
	}
	var snapshot owner.Snapshot
	if err := owner.DecodeJSON(bytes.NewReader(env.Payload), &snapshot); err != nil {
		return 0, err
	}
	return snapshot.Version, nil
}

func setupRenewal(t *testing.T, remaining time.Duration) (string, owner.Trust, *renewalTestCenter) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "signer")
	if err := Prepare(dir); err != nil {
		t.Fatal(err)
	}
	signer, trust, err := LoadSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	_, env, err := saveSnapshot(dir, signer, owner.Snapshot{
		Version: 1, ExpiresAt: now.Add(remaining), Overlay: signer.Overlay,
		DNS:          types.DNSConfig{EnableMagicDNS: true, MagicDNSSuffix: "ack.internal"},
		PacketFilter: []types.FilterRule{owner.DenyAll()},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	return dir, trust, &renewalTestCenter{active: env}
}

func TestTrustedAutoRenewalWaitsUntilDue(t *testing.T) {
	dir, _, center := setupRenewal(t, 72*time.Hour)
	v, err := renewAuthorization(t.Context(), center, dir, DefaultSignedTTL, false)
	if v != 0 || err != nil || len(center.attempts) != 0 {
		t.Fatalf("renewed before the renewal window: v%d (%v)", v, err)
	}
}

func TestTrustedAutoRenewalDoesNotPublishUnconfirmedPolicy(t *testing.T) {
	dir, trust, center := setupRenewal(t, time.Hour)
	signer, _, err := LoadSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	draft := []byte(`{"members":[],"acl":{"acls":[]},"dns":{"enableMagicDNS":false}}`)
	if _, _, err := IssuePolicy(dir, signer, trust, "-", draft, time.Hour); err != nil {
		t.Fatal(err)
	}
	v, err := renewAuthorization(t.Context(), center, dir, DefaultSignedTTL, false)
	if v != 0 || err == nil || len(center.attempts) != 0 {
		t.Fatalf("renewal did not protect the unconfirmed policy: v%d (%v)", v, err)
	}
}

func TestTrustedAutoRenewalRetriesSameVersion(t *testing.T) {
	dir, trust, center := setupRenewal(t, time.Hour)
	previous, err := owner.Verify(trust, center.active)
	if err != nil {
		t.Fatal(err)
	}
	center.dropRequest, center.dropReply = true, true
	for i := 0; i < 2; i++ {
		if _, err := renewAuthorization(t.Context(), center, dir, DefaultSignedTTL, false); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("attempt %d did not surface transport failure: %v", i+1, err)
		}
		if err := requireNoPendingRenewal(dir); err == nil {
			t.Fatal("pending version did not prevent concurrent policy changes")
		}
	}
	v, err := renewAuthorization(t.Context(), center, dir, DefaultSignedTTL, false)
	if v != 2 || err != nil || len(center.attempts) != 2 {
		t.Fatalf("did not reconcile lost reply: v%d (%v), %d sends", v, err, len(center.attempts))
	}
	if !bytes.Equal(center.attempts[0].Payload, center.attempts[1].Payload) ||
		!bytes.Equal(center.attempts[0].Signature, center.attempts[1].Signature) {
		t.Fatal("retry did not reuse the signed envelope")
	}
	next, err := owner.Verify(trust, center.active)
	if err != nil || !next.Snapshot.SamePolicy(previous.Snapshot) ||
		!next.Snapshot.ExpiresAt.After(previous.Snapshot.ExpiresAt) {
		t.Fatalf("renewal altered the policy or did not advance expiry: %v", err)
	}
	signer, published, err := LoadSigner(dir)
	if err != nil || signer.LastVersion != 2 || published.MinimumVersion != 2 {
		t.Fatalf("signing directory was not synchronized: signer=%d trust=%d (%v)", signer.LastVersion, published.MinimumVersion, err)
	}
	if _, err := os.Stat(filepath.Join(dir, renewalFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("renewal journal was not retired: %v", err)
	}
}
