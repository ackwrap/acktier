package exitstream

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

func TestRevalidateDuringAdmission(t *testing.T) {
	checking, resume := make(chan struct{}), make(chan struct{})
	var revoked atomic.Bool
	m := NewManager(Options{
		AllowFlow: func(types.PublicKey, FlowMeta) bool {
			if revoked.Load() {
				return false
			}
			close(checking)
			<-resume
			return true
		},
		DialUpstream: func(ctx context.Context, _ types.PublicKey, _ FlowMeta) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	})
	defer m.Close()
	meta := FlowMeta{SrcIP: netip.MustParseAddr("192.0.2.1"), DstIP: netip.MustParseAddr("192.0.2.2"), DstPort: 443}
	payload, ok := EncodeOpenPayload(meta, nil)
	if !ok {
		t.Fatal("invalid test metadata")
	}
	admitted := make(chan struct{})
	go func() {
		defer close(admitted)
		m.HandleFrame(testPublicKey(1), Frame{Kind: KindOpen, StreamID: 1, Payload: payload}.Marshal())
	}()
	<-checking
	revoked.Store(true)
	scanned := make(chan struct{})
	go func() { m.RevalidateFlows(); close(scanned) }()
	select {
	case <-scanned:
		t.Error("revocation finished while a positive admission decision was pending")
	case <-time.After(20 * time.Millisecond):
	}
	close(resume)
	<-admitted
	<-scanned
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.serverTotal != 0 || len(m.streams) != 0 {
		t.Fatalf("revoked admission left %d streams", len(m.streams))
	}
}

func TestReceiveWindowReservesGapsAndBoundsUnreadData(t *testing.T) {
	s := newStream(1, FlowMeta{}, "", "", 8, nil, BatchSender{}, nil, true, nil)
	defer s.finalize()
	_ = s.SetReadDeadline(time.Now().Add(time.Second))
	deliver := func(seq uint32, data string) {
		s.handleFrame(Frame{Kind: KindData, Seq: seq, Payload: []byte(data)})
		s.mu.Lock()
		defer s.mu.Unlock()
		if used := s.rxReadyBytes + s.rxOOOBytes; used > 8 {
			t.Fatalf("buffered %d bytes with an 8-byte window", used)
		}
	}
	deliver(1, "abc")
	deliver(9, "ij") // Beyond the right edge while the application hasn't read.
	deliver(7, "gh")
	deliver(6, "fgh") // Overlapping OOO data must not consume the gap's budget.
	deliver(4, "defg")
	deliver(9, "i")
	var buf [8]byte
	if _, err := io.ReadFull(s, buf[:]); err != nil || string(buf[:]) != "abcdefgh" {
		t.Fatalf("reassembled %q: %v", buf, err)
	}
	deliver(9, "ijklmnop")
	if _, err := io.ReadFull(s, buf[:]); err != nil || string(buf[:]) != "ijklmnop" {
		t.Fatalf("after window reopened: %q: %v", buf, err)
	}
}

func TestQueuedFramesRetainTheirOwnRoute(t *testing.T) {
	ps := newPeerScheduler()
	ps.running = true
	q1, q2 := &streamOutQueue{id: 1}, &streamOutQueue{id: 2}
	var delivered []string
	sender := func(route string) BatchSender {
		return BatchSender{RouteTag: route, Send: func(frames [][]byte) {
			for _, raw := range frames {
				if string(raw) != route {
					t.Errorf("frame for %q delivered via %q", raw, route)
				}
				delivered = append(delivered, route)
			}
		}}
	}
	for _, priority := range []bool{true, false} {
		ps.enqueue(q1, sender("direct A"), priority, []byte("direct A"))
		ps.enqueue(q2, sender("strict mesh"), priority, []byte("strict mesh"))
		ps.enqueue(q1, sender("direct B"), priority, []byte("direct B"))
		ps.enqueue(q2, sender("auto mesh"), priority, []byte("auto mesh"))
	}
	ps.drain()
	if len(delivered) != 8 {
		t.Fatalf("delivered %d of 8 frames", len(delivered))
	}
}

func TestAbortReplacesPendingDataWithReset(t *testing.T) {
	ps := newPeerScheduler()
	ps.running = true
	var kinds []byte
	s := newStream(1, FlowMeta{}, "", "", 32, ps, BatchSender{Send: func(frames [][]byte) {
		for _, raw := range frames {
			f, _ := Parse(raw)
			kinds = append(kinds, f.Kind)
		}
	}}, nil, true, nil)
	if _, err := s.Write([]byte("pending")); err != nil {
		t.Fatal(err)
	}
	s.Abort(net.ErrClosed)
	s.enqueueFrames(Frame{Kind: KindData, StreamID: s.id}.Marshal())
	ps.drain()
	if !slices.Equal(kinds, []byte{KindRst}) || ps.inFlight != 0 {
		t.Fatalf("after abort: frames %v, in flight %d", kinds, ps.inFlight)
	}
}

func TestCloseAfterRemoteEOFRetriesFINUntilAck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ps := newPeerScheduler()
		ps.running = true
		var fins int
		s := newStream(1, FlowMeta{}, "", "", 32, ps, BatchSender{Send: func(frames [][]byte) {
			for _, raw := range frames {
				if f, _ := Parse(raw); f.Kind == KindFin {
					fins++
				}
			}
		}}, nil, true, nil)
		defer s.finalize()
		s.handleFrame(Frame{Kind: KindFin, Seq: 1, Ack: 1})
		_ = s.Close()
		ps.drain()
		time.Sleep(initialRTO + 2*retransmitTick)
		synctest.Wait()
		if fins < 2 {
			t.Fatalf("sent FIN %d times without an ACK", fins)
		}
		s.handleFrame(Frame{Kind: KindAck, Ack: 2})
		select {
		case <-s.stopCh:
		default:
			t.Fatal("stream still open after FIN acknowledgment")
		}
	})
}

func TestOpenRetriesHaveAbsoluteDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var opens, resets int
		s := newStream(1, FlowMeta{}, "", "", 32, newPeerScheduler(), BatchSender{Send: func(frames [][]byte) {
			for _, raw := range frames {
				f, _ := Parse(raw)
				switch f.Kind {
				case KindOpen:
					opens++
				case KindRst:
					resets++
				}
			}
		}}, []byte("open"), false, nil)
		defer s.finalize()
		readDone := make(chan error, 1)
		go func() { _, err := s.Read(make([]byte, 1)); readDone <- err }()
		time.Sleep(maxUnackedAge + 2*retransmitTick)
		synctest.Wait()
		if opens < 2 || resets != 1 {
			t.Fatalf("after deadline: %d OPEN retries, %d RSTs", opens, resets)
		}
		select {
		case err := <-readDone:
			if err == nil || errors.Is(err, io.EOF) {
				t.Fatalf("expected timeout failure, got %v", err)
			}
		default:
			t.Fatal("read still blocked after OPEN deadline")
		}
	})
}
