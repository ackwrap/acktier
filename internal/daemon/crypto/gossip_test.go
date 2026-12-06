package crypto

import (
	"bytes"
	"testing"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestGossipRecipientAndNetworkBinding(t *testing.T) {
	newNode := func() *Manager {
		key, err := types.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		return NewManager(key)
	}
	a, b, c := newNode(), newNode(), newNode()
	code, err := a.SealJoinCode(b.localPub, "network", "member", "invite-secret")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := b.OpenJoinCode(a.localPub, "network", "member", code); err != nil || got != "invite-secret" {
		t.Fatal("admin could not open join request")
	}
	if _, err := c.OpenJoinCode(a.localPub, "network", "member", code); err == nil {
		t.Fatal("other group member could open join request")
	}
	if _, err := b.OpenJoinCode(c.localPub, "network", "member", code); err == nil {
		t.Fatal("join request was not bound to applying node")
	}
	raw := protocol.EncodePolicyDigest(a.localPub, 7, [32]byte{1})
	wire, err := a.SealGossip(b.localPub, "network", raw)
	if err != nil {
		t.Fatal(err)
	}
	got, err := b.OpenGossip("network", wire)
	if err != nil || !bytes.Equal(raw, got) {
		t.Fatalf("round trip: %x, %v", got, err)
	}
	for _, attempt := range []struct {
		node    *Manager
		network string
		pkt     []byte
	}{
		{b, "other", wire}, {c, "network", wire}, {b, "network", raw},
	} {
		if _, err := attempt.node.OpenGossip(attempt.network, attempt.pkt); err == nil {
			t.Fatal("accepted unbound frame")
		}
	}
	wire[len(wire)-1] ^= 1
	if _, err := b.OpenGossip("network", wire); err == nil {
		t.Fatal("accepted corrupted frame")
	}
}
