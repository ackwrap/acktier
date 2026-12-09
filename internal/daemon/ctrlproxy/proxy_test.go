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

func TestActiveStreamsKeepIndependentReplyPaths(t *testing.T) {
	type delivery struct {
		id   uint64
		kind byte
		path string
	}
	deliveries := make(chan delivery, 16)
	stop := make(chan struct{})
	defer close(stop)
	upstream := make(chan net.Conn, 2)
	m := NewManager(Options{
		AllowServerPeer: func(types.PublicKey) bool { return true },
		DialUpstream: func(context.Context) (net.Conn, error) {
			a, b := net.Pipe()
			upstream <- b
			return a, nil
		},
	})
	defer m.Close()
	peer := types.PublicKey{1}
	receive := func(id uint64, kind byte, path string) {
		f := Frame{StreamID: id, Kind: kind, Window: maxWindow}
		m.HandleFrameVia(peer, f.Marshal(), func(out Frame) {
			select {
			case deliveries <- delivery{out.StreamID, out.Kind, path}:
			case <-stop:
			}
		}, false)
	}
	expect := func(id uint64, kind byte, path string) {
		t.Helper()
		select {
		case got := <-deliveries:
			if got != (delivery{id, kind, path}) {
				t.Fatalf("got %+v; want stream %d kind %d via %s", got, id, kind, path)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for stream %d via %s", id, path)
		}
	}
	receive(1, KindSYN, "tcp")
	expect(1, KindSYNACK, "tcp")
	first := <-upstream
	defer first.Close()
	receive(2, KindSYN, "udp")
	expect(2, KindSYNACK, "udp")
	second := <-upstream
	defer second.Close()
	receive(2, KindACK, "new-udp-port")
	for id := uint64(3); id < 300; id++ {
		receive(id, KindACK, "other")
	}
	if _, err := first.Write([]byte("first stream still open")); err != nil {
		t.Fatal(err)
	}
	expect(1, KindDATA, "tcp")
	receive(1, KindRST, "tcp")
	if _, err := second.Write([]byte("second stream moved")); err != nil {
		t.Fatal(err)
	}
	expect(2, KindDATA, "new-udp-port")
	receive(2, KindRST, "new-udp-port")
}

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

	// Lose all client state without sending a FIN or RST to the relay.
	// A new SYN must reclaim the orphan without raising MaxPerPeer.
	mgrA.Reset()
	ctx4, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	recovered, err := mgrA.Dial(ctx4, keyB)
	if err != nil {
		t.Fatalf("could not reclaim orphaned relay slot after restart: %v", err)
	}
	defer recovered.Close()
}
