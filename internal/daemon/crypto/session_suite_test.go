package crypto

import (
	"crypto/fips140"
	"encoding/binary"
	"fmt"
	"reflect"
	"testing"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

func BenchmarkSessionSuite1280(b *testing.B) {
	for _, suite := range []string{ackAES, ackChaCha} {
		b.Run(suite, func(b *testing.B) {
			c, err := sessionAEAD([32]byte{}, suite)
			if err != nil {
				b.Fatal(err)
			}
			var nonce [12]byte
			var counter uint64
			p := make([]byte, 1280)
			out := make([]byte, 0, len(p)+c.Overhead())
			b.SetBytes(int64(len(p)))
			b.ReportAllocs()
			for b.Loop() {
				counter++
				binary.BigEndian.PutUint64(nonce[4:], counter)
				_ = c.Seal(out[:0], nonce[:], p, nil)
			}
		})
	}
}

func TestSessionSuiteNegotiated(t *testing.T) {
	for _, initSoft := range []bool{true, false} {
		for _, respSoft := range []bool{true, false} {
			t.Run(fmt.Sprintf("soft-%t-%t", initSoft, respSoft), func(t *testing.T) {
				a, b := NewManager(types.PrivateKey{0, 1}), NewManager(types.PrivateKey{0, 2})
				a.SetAuthorizedPeers([]types.PublicKey{b.localPub})
				b.SetAuthorizedPeers([]types.PublicKey{a.localPub})
				a.preferChaCha, b.preferChaCha = initSoft, respSoft
				init, err := a.InitiateHandshake(b.localPub)
				if err != nil || !protocol.IsRelaySignalingPacket(init) {
					t.Fatalf("init: %v", err)
				}
				_, ack, _, err := b.HandleHandshakeInit(init)
				if err != nil || !protocol.IsRelaySignalingPacket(ack) {
					t.Fatalf("ack: %v", err)
				}
				if _, _, err := a.HandleHandshakeAck(ack); err != nil {
					t.Fatal(err)
				}
				wantSuite := ackAES
				if (initSoft || respSoft) && !fips140.Enabled() {
					wantSuite = ackChaCha
				}
				want, err := sessionAEAD([32]byte{}, wantSuite)
				if err != nil {
					t.Fatal(err)
				}
				for _, pair := range [][2]*Manager{{a, b}, {b, a}} {
					peer := pair[1].localPub
					if reflect.TypeOf(pair[0].peers[peer].active.txAEAD) != reflect.TypeOf(want) {
						t.Fatalf("wrong suite; want %s", wantSuite)
					}
					p, err := pair[0].SealPacket(peer, []byte("payload"))
					if err != nil {
						t.Fatal(err)
					}
					if _, plain, err := pair[1].OpenPacket(p); err != nil || string(plain) != "payload" {
						t.Fatalf("open: %v", err)
					}
				}
			})
		}
	}
}

func TestSessionSuiteLegacyRetry(t *testing.T) {
	a, b := NewManager(types.PrivateKey{0, 1}), NewManager(types.PrivateKey{0, 2})
	a.SetAuthorizedPeers([]types.PublicKey{b.localPub})
	b.SetAuthorizedPeers([]types.PublicKey{a.localPub})
	first, err := a.InitiateHandshake(b.localPub)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a V1 peer ignoring the V2 offer. The retry uses a fresh
	// ephemeral key and the exact legacy proof and data-key schedule.
	retry, err := a.InitiateHandshake(b.localPub)
	if err != nil {
		t.Fatal(err)
	}
	_, _, firstKey, _, _, _ := protocol.DecodeHandshakePacket(first)
	_, _, retryKey, _, _, _ := protocol.DecodeHandshakePacket(retry)
	if firstKey == retryKey || a.peers[b.localPub].pending.modern {
		t.Fatal("invalid legacy retry")
	}
	_, ack, _, err := b.HandleHandshakeInit(retry)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.HandleHandshakeAck(ack); err != nil {
		t.Fatal(err)
	}
	if a.peers[b.localPub].negotiatedSuite || b.peers[a.localPub].negotiatedSuite {
		t.Fatal("legacy handshake selected V2")
	}
}
