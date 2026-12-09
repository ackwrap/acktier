package exitstream

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

func testPublicKey(b byte) types.PublicKey {
	var k types.PublicKey
	k[0] = b
	k[31] = ^b
	return k
}

func TestExitStreamZeroRTTHalfCloseAndBackpressure(t *testing.T) {
	clientKey := testPublicKey(1)
	exitKey := testPublicKey(2)

	// Echo-then-bulk upstream server verifying half-close: reads client greeting
	// until EOF, then sends back 256 KiB payload and closes cleanly.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	wantResp := make([]byte, 256<<10)
	_, _ = rand.Read(wantResp)

	serverErrCh := make(chan error, 1)
	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			serverErrCh <- aErr
			return
		}
		defer c.Close()
		req, rErr := io.ReadAll(c)
		if rErr != nil {
			serverErrCh <- rErr
			return
		}
		if string(req) != "client-hello-0rtt" {
			serverErrCh <- errors.New("unexpected greeting: " + string(req))
			return
		}
		_, wErr := c.Write(wantResp)
		serverErrCh <- wErr
	}()

	var clientMgr, exitMgr *Manager
	// Small 32 KiB window exercises strict backpressure across a 256 KiB transfer.
	const smallWin = 32 << 10

	clientMgr = NewManager(Options{
		MaxWindow: smallWin,
		SendBatch: func(peer types.PublicKey, frames [][]byte) {
			if peer != exitKey {
				return
			}
			// Deliver asynchronously to exercise true 0-RTT flight ordering.
			cp := make([][]byte, len(frames))
			for i, f := range frames {
				cp[i] = append([]byte(nil), f...)
			}
			go func() {
				for _, raw := range cp {
					exitMgr.HandleFrame(clientKey, raw)
				}
			}()
		},
	})
	defer clientMgr.Close()

	var allow atomic.Bool
	allow.Store(true)
	exitMgr = NewManager(Options{
		MaxWindow: smallWin,
		SendBatch: func(peer types.PublicKey, frames [][]byte) {
			if peer != clientKey {
				return
			}
			cp := make([][]byte, len(frames))
			for i, f := range frames {
				cp[i] = append([]byte(nil), f...)
			}
			go func() {
				for _, raw := range cp {
					clientMgr.HandleFrame(exitKey, raw)
				}
			}()
		},
		AllowFlow: func(peer types.PublicKey, meta FlowMeta) bool {
			return peer == clientKey && allow.Load() && meta.SrcIP == netip.MustParseAddr("100.64.0.2")
		},
		DialUpstream: func(ctx context.Context, _ FlowMeta) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp4", ln.Addr().String())
		},
	})
	defer exitMgr.Close()

	meta := FlowMeta{
		SrcIP:   netip.MustParseAddr("100.64.0.2"),
		SrcPort: 51234,
		DstIP:   netip.MustParseAddr("203.0.113.80"),
		DstPort: 443,
	}
	conn, err := clientMgr.DialTCP(context.Background(), exitKey, meta)
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	if _, err := conn.Write([]byte("client-hello-0rtt")); err != nil {
		t.Fatalf("Write 0-RTT payload: %v", err)
	}
	if hc, ok := conn.(interface{ CloseWrite() error }); !ok {
		t.Fatal("Stream must implement CloseWrite() for TCP half-close")
	} else if err := hc.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}

	// Pause briefly before reading so the 256 KiB response hits the 32 KiB window ceiling.
	time.Sleep(35 * time.Millisecond)
	s := conn.(*Stream)
	s.mu.Lock()
	bufferedWhilePaused := s.rxReadyBytes + s.rxOOOBytes
	s.mu.Unlock()
	if bufferedWhilePaused > smallWin+MaxPayload {
		t.Fatalf("backpressure violated: buffered %d bytes > window %d", bufferedWhilePaused, smallWin)
	}

	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, wantResp) {
		var srvErr error
		select {
		case srvErr = <-serverErrCh:
		default:
		}
		s.mu.Lock()
		t.Fatalf("payload mismatch: got %d bytes, want %d bytes (rxNext=%d rxFinSet=%v rxFinSeq=%d srvErr=%v)",
			len(got), len(wantResp), s.rxNext, s.rxFinSet, s.rxFinSeq, srvErr)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := <-serverErrCh; err != nil {
		t.Fatalf("upstream server error: %v", err)
	}
}

func TestExitStreamCancelRevalidateAndSACKLossRecovery(t *testing.T) {
	clientKey := testPublicKey(3)
	exitKey := testPublicKey(4)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	payload := make([]byte, 128<<10)
	_, _ = rand.Read(payload)

	hostClosed := make(chan struct{}, 4)
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 16)
				n, _ := conn.Read(buf)
				if n > 0 && buf[0] == 'B' {
					// Infinite writer to test mid-stream cancellation/revocation cleanup.
					chunk := make([]byte, 16<<10)
					for {
						if _, wErr := conn.Write(chunk); wErr != nil {
							hostClosed <- struct{}{}
							return
						}
						time.Sleep(5 * time.Millisecond)
					}
				}
				_, _ = conn.Write(payload)
			}(c)
		}
	}()

	var clientMgr, exitMgr *Manager
	var dropNth atomic.Uint64
	clientMgr = NewManager(Options{
		SendBatch: func(_ types.PublicKey, frames [][]byte) {
			for _, raw := range frames {
				exitMgr.HandleFrame(clientKey, raw)
			}
		},
	})
	defer clientMgr.Close()

	var allow atomic.Bool
	allow.Store(true)
	exitMgr = NewManager(Options{
		SendBatch: func(_ types.PublicKey, frames [][]byte) {
			for _, raw := range frames {
				f, ok := Parse(raw)
				// Drop two middle DATA frames deterministically to verify SACK fast recovery.
				if ok && f.Kind == KindData {
					idx := dropNth.Add(1)
					if idx == 5 || idx == 19 {
						continue
					}
				}
				clientMgr.HandleFrame(exitKey, raw)
			}
		},
		AllowFlow: func(peer types.PublicKey, _ FlowMeta) bool {
			return peer == clientKey && allow.Load()
		},
		DialUpstream: func(ctx context.Context, _ FlowMeta) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp4", ln.Addr().String())
		},
	})
	defer exitMgr.Close()

	meta := FlowMeta{
		SrcIP:   netip.MustParseAddr("100.64.0.2"),
		SrcPort: 50001,
		DstIP:   netip.MustParseAddr("203.0.113.80"),
		DstPort: 443,
	}

	// 1. SACK loss recovery over dropped frames.
	c1, err := clientMgr.DialTCP(context.Background(), exitKey, meta)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c1.Write([]byte("A"))
	got, err := io.ReadAll(c1)
	if err != nil {
		t.Fatalf("ReadAll over lossy link: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("SACK recovery payload mismatch: got %d want %d", len(got), len(payload))
	}
	_ = c1.Close()

	// 2. Client mid-stream cancel sends RST and closes exit upstream socket promptly.
	meta.SrcPort = 50002
	c2, err := clientMgr.DialTCP(context.Background(), exitKey, meta)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c2.Write([]byte("B"))
	one := make([]byte, 1024)
	if _, err := io.ReadFull(c2, one); err != nil {
		t.Fatalf("ReadFull before cancel: %v", err)
	}
	_ = c2.Close()
	select {
	case <-hostClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("exit host connection was not closed after client mid-stream cancellation")
	}

	// 3. Policy revocation via RevalidateFlows aborts active streams with RST.
	meta.SrcPort = 50003
	c3, err := clientMgr.DialTCP(context.Background(), exitKey, meta)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c3.Write([]byte("B"))
	if _, err := io.ReadFull(c3, one); err != nil {
		t.Fatalf("ReadFull before revocation: %v", err)
	}
	allow.Store(false)
	exitMgr.RevalidateFlows()
	_ = c3.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = io.ReadAll(c3)
	if err == nil {
		t.Fatal("expected error after RevalidateFlows policy revocation")
	}
}

func TestPeerSchedulerFairInterleaving(t *testing.T) {
	ps := newPeerScheduler()
	var batches [][][]byte
	var mu sync.Mutex
	sender := BatchSender{
		RouteTag: 1,
		Send: func(frames [][]byte) {
			cp := make([][]byte, len(frames))
			for i, f := range frames {
				cp[i] = append([]byte(nil), f...)
			}
			mu.Lock()
			batches = append(batches, cp)
			mu.Unlock()
		},
	}

	// Pre-populate two concurrent queues under ps.mu so drain interleaves them in one burst.
	var bulk, small [][]byte
	for i := range 32 {
		bulk = append(bulk, Frame{Kind: KindData, StreamID: 100, Seq: uint32(i + 1), Payload: []byte("bulk")}.Marshal())
	}
	for i := range 8 {
		small = append(small, Frame{Kind: KindData, StreamID: 200, Seq: uint32(i + 1), Payload: []byte("fast")}.Marshal())
	}

	ps.mu.Lock()
	q1 := &streamOutQueue{id: 100, sender: sender, frames: bulk, inActive: true}
	q2 := &streamOutQueue{id: 200, sender: sender, frames: small, inActive: true}
	ps.queues[100] = q1
	ps.queues[200] = q2
	ps.active = []*streamOutQueue{q1, q2}
	ps.running = true
	ps.mu.Unlock()
	ps.drain()

	mu.Lock()
	defer mu.Unlock()
	if len(batches) != 1 || len(batches[0]) != 40 {
		t.Fatalf("expected 1 coalesced batch of 40 frames, got %d batches", len(batches))
	}
	// Stream 200 must appear within the very first 16 frames instead of waiting behind all 32 frames of Stream 100.
	seen200Early := false
	for i := 0; i < 16; i++ {
		f, ok := Parse(batches[0][i])
		if ok && f.StreamID == 200 {
			seen200Early = true
			break
		}
	}
	if !seen200Early {
		t.Fatal("Stream 200 was head-of-line blocked behind all 32 frames of Stream 100")
	}
}
