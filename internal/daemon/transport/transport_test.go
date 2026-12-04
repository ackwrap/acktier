package transport_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/pkg/types"
)

// --- In-memory Stream Switch (for TCP without OS sockets) ---

type memAddr string

func (a memAddr) Network() string { return "tcp" }
func (a memAddr) String() string  { return string(a) }

type pipeConn struct {
	net.Conn
	local  net.Addr
	remote net.Addr
}

func (p *pipeConn) LocalAddr() net.Addr  { return p.local }
func (p *pipeConn) RemoteAddr() net.Addr { return p.remote }

type memListener struct {
	addr   memAddr
	accept chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func (l *memListener) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	case c := <-l.accept:
		return c, nil
	}
}

func (l *memListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *memListener) Addr() net.Addr { return l.addr }

type memStreamSwitch struct {
	mu        sync.RWMutex
	listeners map[string]*memListener
	ephemPort atomic.Uint32
}

func newMemStreamSwitch() *memStreamSwitch {
	sw := &memStreamSwitch{listeners: make(map[string]*memListener)}
	sw.ephemPort.Store(50000)
	return sw
}

func (sw *memStreamSwitch) Listen(addr string) net.Listener {
	ln := &memListener{
		addr:   memAddr(addr),
		accept: make(chan net.Conn, 64),
		closed: make(chan struct{}),
	}
	sw.mu.Lock()
	sw.listeners[addr] = ln
	sw.mu.Unlock()
	return ln
}

func (sw *memStreamSwitch) DialFrom(clientIP string) transport.StreamDialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		sw.mu.RLock()
		ln := sw.listeners[addr]
		sw.mu.RUnlock()
		if ln == nil {
			return nil, errors.New("connection refused")
		}
		p := sw.ephemPort.Add(1)
		cAddr := memAddr(fmt.Sprintf("%s:%d", clientIP, p))
		sAddr := memAddr(addr)
		cRaw, sRaw := net.Pipe()
		cConn := &pipeConn{Conn: cRaw, local: cAddr, remote: sAddr}
		sConn := &pipeConn{Conn: sRaw, local: sAddr, remote: cAddr}
		select {
		case <-ln.closed:
			_ = cRaw.Close()
			_ = sRaw.Close()
			return nil, net.ErrClosed
		case ln.accept <- sConn:
			return cConn, nil
		case <-ctx.Done():
			_ = cRaw.Close()
			_ = sRaw.Close()
			return nil, ctx.Err()
		}
	}
}

func TestTCPDriverBidirectional(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	streamSw := newMemStreamSwitch()

	tcpRxB := make(chan types.Endpoint, 1)
	tcpRxA := make(chan []byte, 1)
	tcpA := transport.NewTCPDriver(streamSw.Listen("10.0.0.1:9001"), streamSw.DialFrom("10.0.0.1"), func(pkt []byte, src types.Endpoint) {
		tcpRxA <- pkt
	})
	defer tcpA.Close()
	var tcpB *transport.TCPDriver
	tcpB = transport.NewTCPDriver(streamSw.Listen("10.0.0.2:9001"), streamSw.DialFrom("10.0.0.2"), func(pkt []byte, src types.Endpoint) {
		tcpRxB <- src
		_ = tcpB.Send(ctx, src.Addr, []byte("tcp-pong"))
	})
	defer tcpB.Close()

	if err := tcpA.Send(ctx, "10.0.0.2:9001", []byte("tcp-ping")); err != nil {
		t.Fatalf("TCP Send A->B: %v", err)
	}
	select {
	case <-tcpRxB:
	case <-ctx.Done():
		t.Fatalf("TCP B did not receive packet")
	}
	select {
	case reply := <-tcpRxA:
		if string(reply) != "tcp-pong" {
			t.Fatalf("unexpected TCP reply: %q", reply)
		}
	case <-ctx.Done():
		t.Fatalf("TCP A did not receive reverse reply on pooled socket")
	}
}

func TestSelectorRecoversFromCarrierSendFailure(t *testing.T) {
	selector := transport.NewSelector()
	peer := types.PublicKey{1}
	hy2 := types.Endpoint{Proto: types.ProtoHY2, Addr: "192.0.2.1:443"}
	anyTLS := types.Endpoint{Proto: types.ProtoAnyTLS, Addr: "192.0.2.1:443"}
	expect := func(want types.Endpoint) {
		t.Helper()
		if got, _, ok := selector.BestEndpoint(peer); !ok || got != want {
			t.Fatalf("selected %v (%v), want %v", got, ok, want)
		}
	}
	selector.RecordRx(peer, hy2, time.Millisecond)
	selector.RecordRx(peer, anyTLS, 2*time.Millisecond)
	expect(hy2)
	selector.RecordSendFailure(peer, hy2)
	expect(anyTLS)
	selector.RecordRx(peer, hy2, time.Millisecond)
	if !selector.HasVerifiedEndpoint(peer, hy2) {
		t.Fatal("an authenticated reply should restore the failed carrier as a standby")
	}
	expect(anyTLS)
}

func TestSelectorRevalidatesReplacedTransport(t *testing.T) {
	s := transport.NewSelector()
	peer := types.PublicKey{1}
	old := types.Endpoint{Proto: types.ProtoHY2, Addr: "192.0.2.1:8000"}
	stream := types.Endpoint{Proto: types.ProtoHY2, Addr: "192.0.2.1:38000"}
	replacement := types.Endpoint{Proto: types.ProtoHY2, Addr: "192.0.2.1:8001"}
	tcp := types.Endpoint{Proto: types.ProtoTCP, Addr: "192.0.2.1:8000"}

	s.SyncCandidates(peer, []types.Endpoint{old, tcp})
	s.RecordRx(peer, old, time.Millisecond)
	s.RecordRx(peer, stream, time.Millisecond)
	s.RecordRx(peer, tcp, 15*time.Millisecond)
	if !s.SyncCandidates(peer, []types.Endpoint{old, replacement, tcp}) ||
		!s.HasVerifiedEndpoint(peer, old) || !s.HasVerifiedEndpoint(peer, stream) {
		t.Fatal("adding a candidate should preserve verified paths")
	}

	// This time every advertised HY2 address has changed, despite the same host.
	replacement.Addr = "192.0.2.1:8002"
	if !s.SyncCandidates(peer, []types.Endpoint{replacement, tcp}) {
		t.Fatal("replacement should prompt a new probe")
	}
	if s.HasVerifiedEndpoint(peer, old) || s.HasVerifiedEndpoint(peer, stream) || s.HasVerifiedEndpoint(peer, replacement) {
		t.Fatal("HY2 must be re-verified after its candidates are replaced")
	}
	if got, _, ok := s.BestEndpoint(peer); !ok || got != tcp {
		t.Fatalf("unaffected TCP path should still work: %v (%t)", got, ok)
	}
	s.RecordRx(peer, replacement, 2*time.Millisecond)
	if s.SyncCandidates(peer, []types.Endpoint{replacement, tcp}) || !s.HasVerifiedEndpoint(peer, replacement) {
		t.Fatal("an unchanged map should preserve the newly verified path")
	}
}

func TestTCPDriverSharesAndCancelsDial(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	sw := newMemStreamSwitch()
	const addr = "10.0.0.2:9000"
	received := make(chan string, 1)
	b := transport.NewTCPDriver(sw.Listen(addr), nil, func(pkt []byte, _ types.Endpoint) {
		received <- string(pkt)
	})
	defer b.Close()

	started := make(chan struct{})
	var calls atomic.Int32
	dial := sw.DialFrom("10.0.0.1")
	a := transport.NewTCPDriver(nil, func(ctx context.Context, network, addr string) (net.Conn, error) {
		if calls.Add(1) == 1 {
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return dial(ctx, network, addr)
	}, nil)
	defer a.Close()

	first := make(chan error, 1)
	go func() { first <- a.Send(ctx, addr, []byte("old network")) }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	waitCtx, stop := context.WithTimeout(ctx, 30*time.Millisecond)
	err := a.Send(waitCtx, addr, []byte("concurrent probe"))
	stop()
	if !errors.Is(err, context.DeadlineExceeded) || calls.Load() != 1 {
		t.Fatalf("concurrent send should wait for the active dial: %v, %d dials", err, calls.Load())
	}

	a.ResetConnections()
	select {
	case err := <-first:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("old dial after reset: %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := a.Send(ctx, addr, []byte("new network")); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-received:
		if got != "new network" {
			t.Fatalf("received %q after reset", got)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func TestPlainTCPDriverRefusesStreamPeerBinding(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	sw := newMemStreamSwitch()
	peerA := types.PublicKey{1}

	plainRx := make(chan types.Endpoint, 1)
	plainSrv := transport.NewTCPDriver(sw.Listen("10.0.1.2:9001"), sw.DialFrom("10.0.1.2"), func(_ []byte, src types.Endpoint) {
		select {
		case plainRx <- src:
		default:
		}
	})
	defer plainSrv.Close()
	plainCli := transport.NewTCPDriver(nil, sw.DialFrom("10.0.1.1"), nil)
	defer plainCli.Close()
	if err := plainCli.Send(ctx, "10.0.1.2:9001", []byte("hello")); err != nil {
		t.Fatalf("plain send: %v", err)
	}
	select {
	case src := <-plainRx:
		if _, _, ok := plainSrv.StreamConnInfo(src.Addr); ok {
			t.Fatal("plain TCP driver must not expose stream channel binding")
		}
		if plainSrv.BindPeerRx(src.Addr, 1, peerA) {
			t.Fatal("plain TCP driver must not allow stream peer binding")
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
