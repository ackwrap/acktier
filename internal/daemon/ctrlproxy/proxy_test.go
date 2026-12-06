package ctrlproxy

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"io"
	"math/rand/v2"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

func TestControlProxyReliableOverLossyReorderedChannel(t *testing.T) {
	keyA := types.PublicKey{1}
	keyB := types.PublicKey{2}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Echo server representing the upstream Control Server.
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	var mgrA, mgrB *Manager
	var rngMu sync.Mutex
	rng := rand.New(rand.NewPCG(42, 99))

	deliverLossy := func(dst **Manager, from types.PublicKey, raw []byte) {
		pkt := append([]byte(nil), raw...)
		rngMu.Lock()
		drop := rng.IntN(5) == 0 // 20% packet loss!
		delay := time.Duration(rng.IntN(12)) * time.Millisecond
		rngMu.Unlock()
		if drop {
			return
		}
		time.AfterFunc(delay, func() {
			if m := *dst; m != nil {
				m.HandleFrame(from, pkt)
			}
		})
	}

	mgrA = NewManager(Options{
		SendFrame: func(_ types.PublicKey, raw []byte) {
			deliverLossy(&mgrB, keyA, raw)
		},
	})
	defer mgrA.Close()

	mgrB = NewManager(Options{
		SendFrame: func(_ types.PublicKey, raw []byte) {
			deliverLossy(&mgrA, keyB, raw)
		},
		AllowServerPeer: func(peer types.PublicKey) bool { return peer == keyA },
		DialUpstream: func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", ln.Addr().String())
		},
	})
	defer mgrB.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := mgrA.Dial(ctx, keyB)
	if err != nil {
		t.Fatalf("Dial through lossy relay: %v", err)
	}
	defer conn.Close()

	// Transfer 96 KiB (exceeds the 64 KiB receive window to exercise flow control + retransmit + OOO).
	payload := make([]byte, 96*1024)
	_, _ = crand.Read(payload)

	writeDone := make(chan error, 1)
	go func() {
		_, wErr := conn.Write(payload)
		writeDone <- wErr
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("Write: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("echoed payload mismatch over lossy reordered channel")
	}
}

func TestControlProxyRefusesUnauthorizedAndEnforcesPerPeerCap(t *testing.T) {
	keyA := types.PublicKey{1}
	keyB := types.PublicKey{2}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	var allow bool
	var mgrA, mgrB *Manager
	mgrA = NewManager(Options{
		SendFrame: func(_ types.PublicKey, raw []byte) {
			go mgrB.HandleFrame(keyA, append([]byte(nil), raw...))
		},
	})
	defer mgrA.Close()
	mgrB = NewManager(Options{
		SendFrame: func(_ types.PublicKey, raw []byte) {
			go mgrA.HandleFrame(keyB, append([]byte(nil), raw...))
		},
		AllowServerPeer: func(peer types.PublicKey) bool { return allow && peer == keyA },
		DialUpstream: func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", ln.Addr().String())
		},
		MaxPerPeer: 1,
	})
	defer mgrB.Close()

	// Unauthorized peer is refused promptly with RST.
	ctx1, c1 := context.WithTimeout(context.Background(), 2*time.Second)
	defer c1()
	if _, err := mgrA.Dial(ctx1, keyB); err == nil {
		t.Fatal("expected unauthorized dial to be refused")
	}

	// Authorized peer succeeds up to MaxPerPeer=1; second concurrent dial is refused.
	allow = true
	ctx2, c2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer c2()
	s1, err := mgrA.Dial(ctx2, keyB)
	if err != nil {
		t.Fatalf("first authorized dial failed: %v", err)
	}
	defer s1.Close()

	ctx3, c3 := context.WithTimeout(context.Background(), 2*time.Second)
	defer c3()
	if _, err := mgrA.Dial(ctx3, keyB); err == nil {
		t.Fatal("expected second concurrent dial exceeding MaxPerPeer=1 to be refused")
	}
}
