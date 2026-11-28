package crypto

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"strconv"
	"testing"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestMeshHopAuthMatchesExistingWire(t *testing.T) {
	a, b := newControlTestManager(t), newControlTestManager(t)
	aKey, bKey := a.LocalPublicKey(), b.LocalPublicKey()
	a.SetAuthorizedPeers([]types.PublicKey{bKey})
	b.SetAuthorizedPeers([]types.PublicKey{aKey})
	key, err := derivePeerControlKey(a.localPriv, aKey, bKey)
	if err != nil {
		t.Fatal(err)
	}
	signOriginal := func(input []byte) ([protocol.ControlAuthTagSize]byte, error) {
		mac := hmac.New(sha256.New, key[:])
		_, _ = mac.Write(input)
		return [protocol.ControlAuthTagSize]byte(mac.Sum(nil)), nil
	}

	for worker := range 8 {
		t.Run(strconv.Itoa(worker), func(t *testing.T) {
			t.Parallel()
			for i := range 16 {
				frame := protocol.MeshForward{
					TTL: protocol.DefaultHopTTL, Previous: aKey, Source: aKey, Target: bKey,
					SentAt: 1, Sequence: uint64(16*worker + i + 1),
					Inner: bytes.Repeat([]byte{byte(worker), byte(i)}, 650+i),
				}
				want, err := protocol.EncodeMeshForward(frame, bKey, signOriginal)
				if err != nil {
					t.Fatal(err)
				}
				got, err := protocol.EncodeMeshForwardWithSigner(frame, bKey, a.SignMeshHop)
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("optimized packet differs from original: %v", err)
				}
				if _, err := protocol.DecodeAndVerifyMeshForward(got, bKey, b.VerifyControl); err != nil {
					t.Fatalf("complete-input verifier rejected the new packet: %v", err)
				}
				if _, err := protocol.DecodeMeshForwardWithVerifier(want, b.VerifyMeshHop); err != nil {
					t.Fatalf("optimized verifier rejected the original packet: %v", err)
				}
				got[len(got)-protocol.ControlAuthTagSize-1] ^= 1
				if _, err := protocol.DecodeMeshForwardWithVerifier(got, b.VerifyMeshHop); !errors.Is(err, protocol.ErrControlUnauth) {
					t.Fatalf("payload modification was not rejected: %v", err)
				}
			}
		})
	}
}

func TestControlMACRevocation(t *testing.T) {
	a, b := newControlTestManager(t), newControlTestManager(t)
	aKey, bKey := a.LocalPublicKey(), b.LocalPublicKey()
	a.SetAuthorizedPeers([]types.PublicKey{bKey})
	b.SetAuthorizedPeers([]types.PublicKey{aKey})
	frame := []byte("authenticated mesh frame")
	tag, err := a.SignMeshHop(bKey, frame)
	if err != nil || !b.VerifyMeshHop(aKey, frame, tag) {
		t.Fatalf("could not warm both keyed caches: %v", err)
	}
	a.SetAuthorizedPeers(nil)
	b.SetAuthorizedPeers(nil)
	if _, err := a.SignMeshHop(bKey, frame); !errors.Is(err, ErrUnknownPeer) {
		t.Fatalf("revoked mesh recipient can still be signed for: %v", err)
	}
	if b.VerifyMeshHop(aKey, frame, tag) {
		t.Fatal("cached MAC accepted a revoked mesh sender")
	}
}

func newControlTestManager(t *testing.T) *Manager {
	t.Helper()
	key, err := types.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return NewManager(key)
}
