package crypto_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/crypto"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestConcurrentHandshakeKeepsOneBidirectionalSession(t *testing.T) {
	privA, privB := types.PrivateKey{0, 1}, types.PrivateKey{0, 2}
	pubA, pubB := privA.Public(), privB.Public()
	if bytes.Compare(pubA[:], pubB[:]) > 0 {
		privA, privB = privB, privA
		pubA, pubB = pubB, pubA
	}
	for _, arrival := range []string{"init before ack", "init after ack"} {
		t.Run(arrival, func(t *testing.T) {
			a, b := crypto.NewManager(privA), crypto.NewManager(privB)
			a.SetAuthorizedPeers([]types.PublicKey{pubB})
			b.SetAuthorizedPeers([]types.PublicKey{pubA})

			initA, err := a.InitiateMissingHandshake(pubB)
			if err != nil {
				t.Fatal(err)
			}
			initB, err := b.InitiateMissingHandshake(pubA)
			if err != nil {
				t.Fatal(err)
			}
			if arrival == "init before ack" {
				if sender, winning, _, err := a.HandleHandshakeInit(initB); !errors.Is(err, crypto.ErrConcurrentHandshake) || sender != pubB || !bytes.Equal(winning, initA) {
					t.Fatalf("smaller key should return the original initiation for the verified reply path: %v", err)
				}
			}
			_, ack, _, err := b.HandleHandshakeInit(initA)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := a.HandleHandshakeAck(ack); err != nil {
				t.Fatal(err)
			}
			if _, _, _, err := a.HandleHandshakeInit(initB); !errors.Is(err, crypto.ErrHandshakeReplay) {
				t.Fatalf("a delayed losing initiation must not replace the session: %v", err)
			}
			for _, direction := range []struct {
				sender, receiver *crypto.Manager
				target           types.PublicKey
			}{
				{a, b, pubB},
				{b, a, pubA},
			} {
				wire, err := direction.sender.SealPacket(direction.target, []byte("data"))
				if err != nil {
					t.Fatal(err)
				}
				if _, plain, err := direction.receiver.OpenPacket(wire); err != nil || string(plain) != "data" {
					t.Fatalf("concurrent handshake produced mismatched ciphers: %q (%v)", plain, err)
				}
			}
		})
	}
}

func TestHandshakeAndAEADSession(t *testing.T) {
	privA, _ := types.GeneratePrivateKey()
	privB, _ := types.GeneratePrivateKey()
	pubA := privA.Public()
	pubB := privB.Public()

	mgrA := crypto.NewManager(privA)
	mgrB := crypto.NewManager(privB)

	mgrA.SetAuthorizedPeers([]types.PublicKey{pubB})
	mgrB.SetAuthorizedPeers([]types.PublicKey{pubA})

	if _, err := mgrA.SealOrQueuePacket(pubB, []byte("queued-first-packet")); !errors.Is(err, crypto.ErrNoActiveSession) {
		t.Fatalf("packet should queue before the handshake: %v", err)
	}

	initPkt, err := mgrA.InitiateHandshake(pubB)
	if err != nil {
		t.Fatalf("InitiateHandshake: %v", err)
	}

	gotPeerA, ackPkt, _, err := mgrB.HandleHandshakeInit(initPkt)
	if err != nil {
		t.Fatalf("HandleHandshakeInit: %v", err)
	}
	if gotPeerA != pubA {
		t.Fatalf("expected peer A, got %s", gotPeerA)
	}

	// Replay of same HandshakeInit must be rejected
	if _, _, _, err := mgrB.HandleHandshakeInit(initPkt); err == nil {
		t.Fatalf("expected replay of HandshakeInit to fail")
	}

	gotPeerB, queued, err := mgrA.HandleHandshakeAck(ackPkt)
	if err != nil {
		t.Fatalf("HandleHandshakeAck: %v", err)
	}
	if gotPeerB != pubB || len(queued) != 1 || string(queued[0].Plain) != "queued-first-packet" {
		t.Fatalf("unexpected ack result: peer=%s queued=%d", gotPeerB, len(queued))
	}

	// Bidirectional encrypted traffic + anti-replay check
	wire1, err := mgrA.SealPacket(pubB, []byte("hello-from-A"))
	if err != nil {
		t.Fatalf("SealPacket A->B: %v", err)
	}
	if init, err := mgrB.InitiateMissingHandshake(pubA); err != nil || init != nil {
		t.Fatalf("missing-session recovery should leave the active cipher alone: %x (%v)", init, err)
	}
	sender, plain, err := mgrB.OpenPacket(wire1)
	if err != nil {
		t.Fatalf("OpenPacket B: %v", err)
	}
	if sender != pubA || !bytes.Equal(plain, []byte("hello-from-A")) {
		t.Fatalf("unexpected decrypted payload: %q", plain)
	}
	restarted := crypto.NewManager(privB)
	restarted.SetAuthorizedPeers([]types.PublicKey{pubA})
	if sender, plain, err := restarted.OpenPacket(wire1); !errors.Is(err, crypto.ErrNoActiveSession) || sender != pubA || plain != nil {
		t.Fatalf("restart should only return the claimed peer and missing-session error: %s %x (%v)", sender, plain, err)
	}

	// Replay of wire1 must fail
	if _, _, err := mgrB.OpenPacket(wire1); err == nil {
		t.Fatalf("expected packet replay to be rejected")
	}

	// B -> A
	wire2, err := mgrB.SealPacket(pubA, []byte("reply-from-B"))
	if err != nil {
		t.Fatalf("SealPacket B->A: %v", err)
	}
	senderB, plainB, err := mgrA.OpenPacket(wire2)
	if err != nil || senderB != pubB || string(plainB) != "reply-from-B" {
		t.Fatalf("OpenPacket A failed: err=%v plain=%q", err, plainB)
	}

	// Large out-of-order burst (>64 packets, within 4032-packet replay window) must succeed
	const burst = 512
	frames := make([][]byte, burst)
	for i := range burst {
		frames[i], err = mgrA.SealPacket(pubB, []byte{byte(i), byte(i >> 8)})
		if err != nil {
			t.Fatalf("SealPacket burst %d: %v", i, err)
		}
	}
	for i := burst - 1; i >= 0; i-- {
		if _, _, err := mgrB.OpenPacket(frames[i]); err != nil {
			t.Fatalf("OpenPacket reverse order %d failed: %v", i, err)
		}
	}
	if _, _, err := mgrB.OpenPacket(frames[0]); !errors.Is(err, crypto.ErrReplayPacket) {
		t.Fatalf("expected replay error after reverse burst, got %v", err)
	}
}
