package crypto

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"strconv"
	"testing"
	"time"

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

func TestMeshGMACSignVerifyAndRevocation(t *testing.T) {
	a, b, c := newControlTestManager(t), newControlTestManager(t), newControlTestManager(t)
	aKey, bKey, cKey := a.LocalPublicKey(), b.LocalPublicKey(), c.LocalPublicKey()
	a.SetAuthorizedPeers([]types.PublicKey{bKey, cKey})
	b.SetAuthorizedPeers([]types.PublicKey{aKey, cKey})
	c.SetAuthorizedPeers([]types.PublicKey{aKey, bKey})
	now := time.Now()

	// Before MeshBind salt exchange, B must reject A's GMAC frames.
	if b.VerifyMeshGMAC(aKey, now.Unix(), 1, []byte("uninitialized"), [protocol.ControlAuthTagSize]byte{}) {
		t.Fatal("accepted GMAC before rx salt was installed")
	}
	saltA, _ := a.MeshTxSalt(bKey)
	saltB, _ := b.MeshTxSalt(aKey)
	if ok, _ := b.AcceptMeshBind(aKey, now.UnixNano(), saltA); !ok {
		t.Fatal("bind B<-A failed")
	}
	if ok, _ := a.AcceptMeshBind(bKey, now.UnixNano(), saltB); !ok {
		t.Fatal("bind A<-B failed")
	}
	// Direction separation: B's key for A->B must NOT verify a tag signed by B for B->A even with same seq.
	dirBody := bytes.Repeat([]byte{0x42}, 256)
	txPeer := a.peers[bKey]
	seq := txPeer.txGMACSeq.Add(1)
	tagAB, err := txPeer.signMeshGMAC(bKey, now.Unix(), seq, dirBody)
	if err != nil || !b.VerifyMeshGMAC(aKey, now.Unix(), seq, dirBody, tagAB) {
		t.Fatalf("A->B GMAC failed: %v", err)
	}
	if a.VerifyMeshGMAC(bKey, now.Unix(), seq, dirBody, tagAB) {
		t.Fatal("A->B GMAC tag was accepted in reverse B->A direction")
	}

	t.Run("parallel", func(t *testing.T) {
		for worker := range 4 {
			t.Run(strconv.Itoa(worker), func(t *testing.T) {
				t.Parallel()
				for i := range 16 {
					frame := protocol.MeshForward{
						TTL: protocol.DefaultHopTTL, Previous: aKey, Source: aKey, Target: cKey,
						SentAt: now.Unix(),
						Inner:  bytes.Repeat([]byte{byte(worker + 1), byte(i + 1)}, 64),
					}
					pkt, err := a.EncodeMeshFast(nil, bKey, frame, false)
					if err != nil || pkt == nil {
						t.Fatalf("encode mesh fast: %v", err)
					}
					pkt[len(pkt)-protocol.ControlAuthTagSize-1] ^= 1
					if _, err := protocol.DecodeMeshFastWithVerifier(pkt, b.VerifyMeshGMAC); !errors.Is(err, protocol.ErrControlUnauth) {
						t.Fatalf("tampered tail accepted GMAC frame: %v", err)
					}
					pkt[len(pkt)-protocol.ControlAuthTagSize-1] ^= 1
					got, err := protocol.DecodeMeshFastWithVerifier(pkt, b.VerifyMeshGMAC)
					if err != nil {
						t.Fatalf("verify mesh fast: %v", err)
					}
					if got.Previous != aKey || got.Target != cKey || !bytes.Equal(got.Inner, frame.Inner) {
						t.Fatalf("decoded frame mismatch")
					}
					// Wrong recipient must reject.
					if _, err := protocol.DecodeMeshFastWithVerifier(pkt, c.VerifyMeshGMAC); !errors.Is(err, protocol.ErrControlUnauth) {
						t.Fatalf("wrong recipient accepted GMAC frame: %v", err)
					}
					if _, err := protocol.DecodeMeshFastWithVerifier(pkt, b.VerifyMeshGMAC); !errors.Is(err, protocol.ErrControlUnauth) {
						t.Fatalf("replayed GMAC frame accepted: %v", err)
					}
				}
			})
		}
	})

	frame := protocol.MeshForward{
		TTL: protocol.DefaultHopTTL, Previous: aKey, Source: aKey, Target: cKey,
		SentAt: now.Unix(), Inner: bytes.Repeat([]byte{0x42}, 64),
	}
	old, err := a.EncodeMeshFast(nil, bKey, frame, false)
	if err != nil || old == nil {
		t.Fatalf("encode old generation: %v", err)
	}
	a.SetAuthorizedPeers(nil)
	if pkt, err := a.EncodeMeshFast(nil, bKey, frame, false); err != nil || pkt != nil {
		t.Fatalf("revoked peer still signed GMAC: %v", err)
	}
	a.SetAuthorizedPeers([]types.PublicKey{bKey})
	newSalt, ok := a.MeshTxSalt(bKey)
	if !ok || newSalt == saltA {
		t.Fatal("reauthorization reused the transmit salt")
	}
	if ok, rotated := b.AcceptMeshBind(aKey, now.Add(time.Nanosecond).UnixNano(), newSalt); !ok || !rotated {
		t.Fatal("peer did not install the new receive generation")
	}
	if ok, _ := b.AcceptMeshBind(aKey, now.UnixNano(), saltA); ok {
		t.Fatal("an older bind rolled the receive key back")
	}
	if _, err := protocol.DecodeMeshFastWithVerifier(old, b.VerifyMeshGMAC); !errors.Is(err, protocol.ErrControlUnauth) {
		t.Fatalf("accepted an old frame after key rotation: %v", err)
	}
	pkt, err := a.EncodeMeshFast(nil, bKey, frame, false)
	if err != nil || pkt == nil {
		t.Fatalf("encode new generation: %v", err)
	}
	if _, err := protocol.DecodeMeshFastWithVerifier(pkt, b.VerifyMeshGMAC); err != nil {
		t.Fatalf("rejoined peer frame was rejected: %v", err)
	}
	pkt, err = a.EncodeMeshFast(nil, bKey, frame, false)
	if err != nil || pkt == nil {
		t.Fatalf("encode before receiver revocation: %v", err)
	}
	b.SetAuthorizedPeers(nil)
	if _, err := protocol.DecodeMeshFastWithVerifier(pkt, b.VerifyMeshGMAC); !errors.Is(err, protocol.ErrControlUnauth) {
		t.Fatalf("accepted a revoked peer: %v", err)
	}
}

func BenchmarkMeshAuth1280B(b *testing.B) {
	a, peer := newControlTestManager(&testing.T{}), newControlTestManager(&testing.T{})
	aKey, pKey := a.LocalPublicKey(), peer.LocalPublicKey()
	a.SetAuthorizedPeers([]types.PublicKey{pKey})
	peer.SetAuthorizedPeers([]types.PublicKey{aKey})
	salt, _ := a.MeshTxSalt(pKey)
	peer.AcceptMeshBind(aKey, time.Now().UnixNano(), salt)
	txPeer, rxPeer := a.peers[pKey], peer.peers[aKey]
	rx := rxPeer.rxGMAC.Load()
	frame := bytes.Repeat([]byte{0x5A}, 1280)

	b.Run("HMAC-SHA256_Sign+Verify", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			tag, err := a.SignMeshHop(pKey, frame)
			if err != nil || !peer.VerifyMeshHop(aKey, frame, tag) {
				b.Fatal("hmac failed")
			}
		}
	})

	b.Run("FullFrame-AES256-GMAC_Sign+Verify", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := range b.N {
			seq := uint64(i + 1)
			tag, err := txPeer.signMeshGMAC(pKey, 0, seq, frame)
			if err != nil || !rxPeer.verifyMeshGMACTag(rx, seq, frame, tag) {
				b.Fatal("gmac failed")
			}
		}
	})
}

func newControlTestManager(t *testing.T) *Manager {
	t.Helper()
	key, err := types.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return NewManager(key)
}
