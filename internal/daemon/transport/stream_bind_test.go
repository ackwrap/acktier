package transport

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

type pipeAddr string

func (a pipeAddr) Network() string { return "tcp" }
func (a pipeAddr) String() string  { return string(a) }

type boundPipeConn struct {
	net.Conn
	local, remote net.Addr
	ekm           [32]byte
	hasEKM        bool
}

func (p *boundPipeConn) LocalAddr() net.Addr              { return p.local }
func (p *boundPipeConn) RemoteAddr() net.Addr             { return p.remote }
func (p *boundPipeConn) ChannelBinding() ([32]byte, bool) { return p.ekm, p.hasEKM }

type singleListener struct {
	addr   net.Addr
	accept chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func (l *singleListener) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	case c := <-l.accept:
		return c, nil
	}
}
func (l *singleListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}
func (l *singleListener) Addr() net.Addr { return l.addr }

func TestEncryptedStreamPeerBindingBatchAndRevocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	ln := &singleListener{
		addr:   pipeAddr("10.0.2.2:9443"),
		accept: make(chan net.Conn, 4),
		closed: make(chan struct{}),
	}
	var dialCount atomic.Int32
	sharedEKM := [32]byte{1, 2, 3, 4, 5, 6, 7, 8}
	dial := func(ctx context.Context, _, addr string) (net.Conn, error) {
		dialCount.Add(1)
		cRaw, sRaw := net.Pipe()
		cConn := &boundPipeConn{Conn: cRaw, local: pipeAddr("10.0.2.1:50001"), remote: pipeAddr(addr), ekm: sharedEKM, hasEKM: true}
		sConn := &boundPipeConn{Conn: sRaw, local: pipeAddr(addr), remote: pipeAddr("10.0.2.1:50001"), ekm: sharedEKM, hasEKM: true}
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

	encRx := make(chan types.Endpoint, 4)
	var batchCount atomic.Int32
	encSrv := newStreamDriver(types.ProtoHY2, ln, dial, nil)
	encSrv.SetBatchHandler(func(pkts [][]byte, src types.Endpoint, _ uint64) {
		batchCount.Add(int32(len(pkts)))
		select {
		case encRx <- src:
		default:
		}
	})
	defer encSrv.Close()

	encCli := newStreamDriver(types.ProtoHY2, nil, dial, nil)
	defer encCli.Close()

	if _, err := encCli.SendBatch(ctx, "10.0.2.2:9443", [][]byte{[]byte("f1"), []byte("f2"), []byte("f3")}); err != nil {
		t.Fatalf("encrypted batch send: %v", err)
	}
	var srcEp types.Endpoint
	select {
	case srcEp = <-encRx:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	deadline := time.Now().Add(2 * time.Second)
	for batchCount.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if batchCount.Load() != 3 {
		t.Fatalf("expected 3 batched frames, got %d", batchCount.Load())
	}

	srvConnID, srvEKM, ok := encSrv.StreamConnInfo(srcEp.Addr)
	if !ok || srvConnID == 0 || srvEKM != sharedEKM {
		t.Fatalf("StreamConnInfo mismatch: id=%d ok=%v", srvConnID, ok)
	}
	peerA := types.PublicKey{1}
	peerB := types.PublicKey{2}

	// Tx binding must fail before Rx binding (mutual confirmation required).
	if encSrv.BindPeerTx(srcEp.Addr, srvConnID, peerA) {
		t.Fatal("BindPeerTx succeeded before BindPeerRx")
	}
	// Wrong connID must fail.
	if encSrv.BindPeerRx(srcEp.Addr, srvConnID+99, peerA) {
		t.Fatal("BindPeerRx succeeded with wrong connID")
	}
	if !encSrv.BindPeerRx(srcEp.Addr, srvConnID, peerA) {
		t.Fatal("BindPeerRx failed on valid connID")
	}
	if got, ok := encSrv.BoundPeerRx(srcEp.Addr, srvConnID); !ok || got != peerA {
		t.Fatalf("BoundPeerRx=%v ok=%v, want %v", got, ok, peerA)
	}
	if _, ok := encSrv.BoundPeerRx(srcEp.Addr, srvConnID+1); ok {
		t.Fatal("receive callback on a different connection inherited the binding")
	}
	if encSrv.BindPeerRx(srcEp.Addr, srvConnID, peerB) {
		t.Fatal("HY2 stream allowed rebinding to a different peer")
	}
	if _, ok := encSrv.BoundTxConnID(srcEp.Addr, peerA); ok {
		t.Fatal("BoundTxConnID returned true before BindPeerTx")
	}
	if !encSrv.BindPeerTx(srcEp.Addr, srvConnID, peerA) {
		t.Fatal("BindPeerTx failed after BindPeerRx")
	}
	if gotID, ok := encSrv.BoundTxConnID(srcEp.Addr, peerA); !ok || gotID != srvConnID {
		t.Fatalf("BoundTxConnID=%d ok=%v, want %d", gotID, ok, srvConnID)
	}

	// DisconnectPeer tears down the bound stream, and SendBoundBatch MUST NOT redial.
	encSrv.DisconnectPeer(peerA)
	if _, ok := encSrv.BoundPeerRx(srcEp.Addr, srvConnID); ok {
		t.Fatal("BoundPeerRx still present after DisconnectPeer")
	}
	beforeDials := dialCount.Load()
	if _, err := encSrv.SendBoundBatch(ctx, srcEp.Addr, srvConnID, peerA, [][]byte{[]byte("unauth")}); err == nil {
		t.Fatal("SendBoundBatch succeeded after disconnect")
	}
	if dialCount.Load() != beforeDials {
		t.Fatal("SendBoundBatch triggered a redial on a disconnected bound stream")
	}
}
