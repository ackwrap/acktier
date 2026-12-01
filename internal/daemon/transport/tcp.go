package transport

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	tcpFirstFrameTimeout = 5 * time.Second
	tcpIdleReadTimeout   = 90 * time.Second
	maxTCPPeerConns      = 512
	tcpPreAuthBufferSize = 4 << 10
	peerStreamBufferSize = 256 << 10
	maxStreamRecvBatch   = 128
)

// StreamDialFunc dials a stream connection (TCP or in-memory test pipe).
type StreamDialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

var nextStreamConnID atomic.Uint64

type tcpPeerConn struct {
	id                uint64
	addr              string
	conn              net.Conn
	inbound           bool
	ekm               [32]byte
	hasEKM            bool
	writeMu           sync.Mutex
	hy2WriteGate      chan struct{}
	writer            *bufio.Writer
	nextWriteDeadline time.Time
	sendBuffer        tcpWriteBuffer
	authenticated     atomic.Bool
	rxBoundPeer       atomic.Pointer[types.PublicKey]
	txBoundPeer       atomic.Pointer[types.PublicKey]
}

func (d *TCPDriver) newPeerConn(addr string, conn net.Conn, inbound bool) *tcpPeerConn {
	tc := &tcpPeerConn{
		id:      nextStreamConnID.Add(1),
		addr:    addr,
		conn:    conn,
		inbound: inbound,
	}
	if cb, ok := conn.(channelBoundConn); ok {
		tc.ekm, tc.hasEKM = cb.ChannelBinding()
	}
	if d.proto == types.ProtoTCP || d.proto == types.ProtoAnyTLS {
		tc.sendBuffer.init(conn, &d.writeBuffers)
	} else if d.proto == types.ProtoHY2 {
		tc.hy2WriteGate = make(chan struct{}, 1)
	}
	return tc
}

func (tc *tcpPeerConn) close() {
	// Close the socket first to unblock any active writer.
	_ = tc.conn.Close()
	tc.sendBuffer.release(&tc.writeMu)
}

type peerStreamDial struct {
	done   chan struct{}
	cancel context.CancelFunc
	conn   *tcpPeerConn
	err    error
}

type inboundReservation struct {
	token uint64
	done  chan struct{}
	err   error
}

func (tc *tcpPeerConn) sendBatch(ctx context.Context, pkts [][]byte) (int, error) {
	if tc.hy2WriteGate != nil {
		// Most batches have a single writer. Consult Done only when waiting
		// so an uncontended write doesn't allocate a context channel.
		select {
		case tc.hy2WriteGate <- struct{}{}:
		default:
			select {
			case tc.hy2WriteGate <- struct{}{}:
			case <-ctx.Done():
				return 0, ctx.Err()
			}
		}
		defer func() { <-tc.hy2WriteGate }()
	} else {
		tc.writeMu.Lock()
		defer tc.writeMu.Unlock()
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	now := time.Now()
	tc.sendBuffer.sample(now)
	if limit, ok := ctx.Deadline(); ok && limit.Before(now.Add(5*time.Second)) {
		_ = tc.conn.SetWriteDeadline(limit)
		tc.nextWriteDeadline = time.Time{}
	} else if now.After(tc.nextWriteDeadline) {
		_ = tc.conn.SetWriteDeadline(now.Add(5 * time.Second))
		tc.nextWriteDeadline = now.Add(time.Second)
	}
	if tc.writer == nil {
		tc.writer = bufio.NewWriterSize(tc.conn, peerStreamBufferSize)
	}
	if binder, ok := tc.conn.(writeConfirmContextBinder); ok {
		if unbind := binder.BindWriteContext(ctx); unbind != nil {
			defer unbind()
		}
	}
	n, err := protocol.WriteFrames(tc.writer, pkts)
	if n > 0 && tc.hy2WriteGate == nil {
		totalBytes := 0
		for _, p := range pkts[:n] {
			totalBytes += len(p) + 2
		}
		tc.sendBuffer.sampleTx(now, totalBytes)
	}
	if err != nil && err != protocol.ErrFrameTooLarge {
		_ = tc.conn.Close()
	}
	return n, err
}

// TCPDriver multiplexes length-prefixed wire frames over pooled full-duplex TCP connections.
type TCPDriver struct {
	proto        types.TransportProto
	ln           net.Listener
	dial         StreamDialFunc
	onRecv       PacketHandler
	batchHandler atomic.Pointer[BatchPacketHandler]
	writeBuffers tcpWriteBufferBudget

	mu        sync.RWMutex
	resetGen  uint64
	conns     map[string]*tcpPeerConn
	dials     map[string]*peerStreamDial
	reserved  map[string]*inboundReservation
	closeOnce sync.Once
	closed    chan struct{}
}

type writeConfirmContextBinder interface {
	BindWriteContext(ctx context.Context) func()
}

func (d *TCPDriver) SetBatchHandler(fn BatchPacketHandler) {
	if fn == nil {
		d.batchHandler.Store(nil)
		return
	}
	d.batchHandler.Store(&fn)
}

func (d *TCPDriver) supportsStreamBinding() bool {
	return d.proto == types.ProtoHY2 || d.proto == types.ProtoAnyTLS
}

func (d *TCPDriver) TCPConnectionID(addr string) uint64 {
	if d.proto != types.ProtoTCP {
		return 0
	}
	d.mu.RLock()
	tc := d.conns[addr]
	d.mu.RUnlock()
	if tc == nil {
		return 0
	}
	return tc.id
}

func (d *TCPDriver) SendTCPConnectionBatch(ctx context.Context, addr string, connID uint64, pkts [][]byte) (int, error) {
	if d.proto != types.ProtoTCP || connID == 0 {
		return 0, net.ErrClosed
	}
	d.mu.RLock()
	tc := d.conns[addr]
	d.mu.RUnlock()
	if tc == nil || tc.id != connID {
		return 0, net.ErrClosed
	}
	return d.sendExistingBatch(ctx, tc, pkts)
}

// StreamConnInfo returns the active connection's unique instance ID and TLS EKM channel binding.
func (d *TCPDriver) StreamConnInfo(addr string) (uint64, [32]byte, bool) {
	if !d.supportsStreamBinding() {
		return 0, [32]byte{}, false
	}
	d.mu.RLock()
	tc := d.conns[addr]
	d.mu.RUnlock()
	if tc == nil || !tc.hasEKM {
		return 0, [32]byte{}, false
	}
	return tc.id, tc.ekm, true
}

// BindPeerRx binds the remote peer's identity for inbound PacketMeshBound frames on exact connID.
// MarkAuthenticated marks the stream connection as peer-authenticated so
// readConnLoop may safely upgrade from the 4 KiB pre-auth buffer to the 256 KiB batch buffer.
func (d *TCPDriver) MarkAuthenticated(addr string, connID uint64) {
	if connID == 0 {
		return
	}
	d.mu.RLock()
	tc := d.conns[addr]
	d.mu.RUnlock()
	if tc != nil && tc.id == connID {
		tc.authenticated.Store(true)
	}
}

func (d *TCPDriver) BindPeerRx(addr string, connID uint64, peer types.PublicKey) bool {
	if !d.supportsStreamBinding() || connID == 0 || peer.IsZero() {
		return false
	}
	d.mu.RLock()
	tc := d.conns[addr]
	d.mu.RUnlock()
	if tc == nil || tc.id != connID || !tc.hasEKM {
		return false
	}
	if cur := tc.rxBoundPeer.Load(); cur != nil {
		return *cur == peer
	}
	k := peer
	if tc.rxBoundPeer.CompareAndSwap(nil, &k) {
		return true
	}
	cur := tc.rxBoundPeer.Load()
	return cur != nil && *cur == peer
}

// BindPeerTx marks exact connID as mutually confirmed for outbound PacketMeshBound frames to peer.
// Requires rxBoundPeer to already match peer on the same connection instance.
func (d *TCPDriver) BindPeerTx(addr string, connID uint64, peer types.PublicKey) bool {
	if !d.supportsStreamBinding() || connID == 0 || peer.IsZero() {
		return false
	}
	d.mu.RLock()
	tc := d.conns[addr]
	d.mu.RUnlock()
	if tc == nil || tc.id != connID || !tc.hasEKM {
		return false
	}
	rx := tc.rxBoundPeer.Load()
	if rx == nil || *rx != peer {
		return false
	}
	if cur := tc.txBoundPeer.Load(); cur != nil {
		return *cur == peer
	}
	k := peer
	if tc.txBoundPeer.CompareAndSwap(nil, &k) {
		return true
	}
	cur := tc.txBoundPeer.Load()
	return cur != nil && *cur == peer
}

// BoundPeerRx returns the authenticated peer identity on the specific receive connection.
func (d *TCPDriver) BoundPeerRx(addr string, connID uint64) (types.PublicKey, bool) {
	if !d.supportsStreamBinding() {
		return types.PublicKey{}, false
	}
	d.mu.RLock()
	tc := d.conns[addr]
	d.mu.RUnlock()
	if tc == nil || tc.id != connID || !tc.hasEKM {
		return types.PublicKey{}, false
	}
	if cur := tc.rxBoundPeer.Load(); cur != nil {
		return *cur, true
	}
	return types.PublicKey{}, false
}

// BoundTxConnID returns the active connID if and only if the connection is mutually bound (rx & tx) to peer.
func (d *TCPDriver) BoundTxConnID(addr string, peer types.PublicKey) (uint64, bool) {
	if !d.supportsStreamBinding() || peer.IsZero() {
		return 0, false
	}
	d.mu.RLock()
	tc := d.conns[addr]
	d.mu.RUnlock()
	if tc == nil || !tc.hasEKM {
		return 0, false
	}
	rx := tc.rxBoundPeer.Load()
	tx := tc.txBoundPeer.Load()
	if rx != nil && *rx == peer && tx != nil && *tx == peer {
		return tc.id, true
	}
	return 0, false
}

// SendBoundBatch writes frames ONLY to the exact mutually-bound connection instance connID.
// On write error it removes the broken connection and NEVER redials, preventing unauthenticated
// PacketMeshBound frames from leaking onto a newly dialed unbound connection.
func (d *TCPDriver) SendBoundBatch(ctx context.Context, addr string, connID uint64, peer types.PublicKey, pkts [][]byte) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if len(pkts) == 0 {
		return 0, nil
	}
	if !d.supportsStreamBinding() || connID == 0 || peer.IsZero() {
		return 0, errors.New("stream not bound")
	}
	d.mu.RLock()
	tc := d.conns[addr]
	d.mu.RUnlock()
	if tc == nil || tc.id != connID || !tc.hasEKM {
		return 0, errors.New("bound stream changed or closed")
	}
	rx := tc.rxBoundPeer.Load()
	tx := tc.txBoundPeer.Load()
	if rx == nil || *rx != peer || tx == nil || *tx != peer {
		return 0, errors.New("bound stream peer mismatch")
	}
	return d.sendExistingBatch(ctx, tc, pkts)
}

func (d *TCPDriver) sendExistingBatch(ctx context.Context, tc *tcpPeerConn, pkts [][]byte) (int, error) {
	n, err := tc.sendBatch(ctx, pkts)
	if err != nil && err != context.Canceled && err != context.DeadlineExceeded && err != protocol.ErrFrameTooLarge {
		d.removeConn(tc.addr, tc)
	}
	return n, err
}

func (d *TCPDriver) DisconnectPeer(peer types.PublicKey) {
	if !d.supportsStreamBinding() || peer.IsZero() {
		return
	}
	var toClose []*tcpPeerConn
	d.mu.Lock()
	for addr, tc := range d.conns {
		rx := tc.rxBoundPeer.Load()
		tx := tc.txBoundPeer.Load()
		if (rx != nil && *rx == peer) || (tx != nil && *tx == peer) {
			delete(d.conns, addr)
			toClose = append(toClose, tc)
		}
	}
	d.mu.Unlock()
	for _, tc := range toClose {
		tc.close()
	}
}

func NewTCPDriver(ln net.Listener, dial StreamDialFunc, onRecv PacketHandler) *TCPDriver {
	return newStreamDriver(types.ProtoTCP, ln, dial, onRecv)
}

func newStreamDriver(proto types.TransportProto, ln net.Listener, dial StreamDialFunc, onRecv PacketHandler) *TCPDriver {
	td := &TCPDriver{
		proto:  proto,
		ln:     ln,
		dial:   streamDialer(dial),
		onRecv: onRecv,
		conns:    make(map[string]*tcpPeerConn),
		dials:    make(map[string]*peerStreamDial),
		reserved: make(map[string]*inboundReservation),
		closed:   make(chan struct{}),
	}
	if ln != nil {
		go td.acceptLoop()
	}
	return td
}

func (d *TCPDriver) Proto() types.TransportProto { return d.proto }

func (d *TCPDriver) LocalAddr() string {
	if d.ln == nil || d.ln.Addr() == nil {
		return ""
	}
	return d.ln.Addr().String()
}

func (d *TCPDriver) Send(ctx context.Context, addr string, pkt []byte) error {
	_, err := d.SendBatch(ctx, addr, [][]byte{pkt})
	return err
}

func (d *TCPDriver) SendBatch(ctx context.Context, addr string, pkts [][]byte) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if len(pkts) == 0 {
		return 0, nil
	}
	d.mu.RLock()
	existing := d.conns[addr]
	d.mu.RUnlock()

	sent := 0
	if existing != nil {
		n, err := existing.sendBatch(ctx, pkts)
		sent = n
		if err == nil || err == context.Canceled || err == context.DeadlineExceeded || err == protocol.ErrFrameTooLarge {
			return sent, err
		}
		d.removeConn(addr, existing)
		if existing.inbound {
			// An accepted stream's source port is usually not a listener.
			return sent, err
		}
	}

	tc, err := d.dialPeer(ctx, addr)
	if err != nil {
		return sent, err
	}
	n, err := tc.sendBatch(ctx, pkts[sent:])
	if err != nil && err != context.Canceled && err != context.DeadlineExceeded && err != protocol.ErrFrameTooLarge {
		d.removeConn(addr, tc)
	}
	return sent + n, err
}

func (d *TCPDriver) dialPeer(ctx context.Context, addr string) (*tcpPeerConn, error) {
	var dial *peerStreamDial
	var dialCtx context.Context
	var cancel context.CancelFunc
	var resetGen uint64
	waited := false
	for {
		d.mu.Lock()
		select {
		case <-d.closed:
			d.mu.Unlock()
			return nil, net.ErrClosed
		default:
		}
		if waited && d.resetGen != resetGen {
			d.mu.Unlock()
			return nil, net.ErrClosed
		}
		resetGen = d.resetGen
		if tc := d.conns[addr]; tc != nil {
			d.mu.Unlock()
			return tc, nil
		}
		if existing := d.dials[addr]; existing != nil {
			d.mu.Unlock()
			select {
			case <-existing.done:
				return existing.conn, existing.err
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if res := d.reserved[addr]; res != nil {
			waited = true
			d.mu.Unlock()
			select {
			case <-res.done:
				if res.err != nil {
					return nil, res.err
				}
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if len(d.conns)+len(d.dials)+len(d.reserved) >= maxTCPPeerConns {
			d.mu.Unlock()
			return nil, errors.New("peer connection pool at capacity")
		}
		dialCtx, cancel = context.WithTimeout(ctx, 4*time.Second)
		dial = &peerStreamDial{done: make(chan struct{}), cancel: cancel}
		d.dials[addr] = dial
		d.mu.Unlock()
		break
	}

	conn, err := d.dial(dialCtx, "tcp", addr)
	if err == nil {
		err = dialCtx.Err()
	}
	cancel()

	d.mu.Lock()
	installed := false
	switch {
	case d.dials[addr] != dial:
		// ResetConnections detached the dial before it returned.
		dial.err = net.ErrClosed
	default:
		delete(d.dials, addr)
		if tc := d.conns[addr]; tc != nil {
			dial.conn = tc
		} else if err == nil {
			dial.conn = d.newPeerConn(addr, conn, false)
			d.conns[addr] = dial.conn
			installed = true
		} else {
			dial.err = err
		}
	}
	close(dial.done)
	d.mu.Unlock()
	if installed {
		go d.readConnLoop(dial.conn)
	} else if conn != nil {
		_ = conn.Close()
	}
	return dial.conn, dial.err
}

func (d *TCPDriver) acceptLoop() {
	for {
		conn, err := d.ln.Accept()
		if err != nil {
			select {
			case <-d.closed:
				return
			default:
				continue
			}
		}
		if !d.acceptConn(conn.RemoteAddr().String(), conn) {
			_ = conn.Close()
		}
	}
}

func (d *TCPDriver) acceptConn(addr string, conn net.Conn) bool {
	d.mu.Lock()
	select {
	case <-d.closed:
		d.mu.Unlock()
		return false
	default:
	}
	if d.conns[addr] != nil {
		d.mu.Unlock()
		return false
	}
	if _, ok := d.reserved[addr]; ok || len(d.conns)+len(d.dials)+len(d.reserved) >= maxTCPPeerConns {
		d.mu.Unlock()
		return false
	}
	tc := d.newPeerConn(addr, conn, true)
	d.conns[addr] = tc
	d.mu.Unlock()
	go d.readConnLoop(tc)
	return true
}

// reserveInbound claims an inbound pool slot for addr before the transport
// writes its protocol-level acceptance response, avoiding holding d.mu across
// network I/O. It shares address occupancy with active connections and
// in-flight outbound dials. Every ok return carries a unique token invalidated
// by ResetConnections and must be paired with commitInbound or releaseInbound.
func (d *TCPDriver) reserveInbound(addr string) (uint64, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	select {
	case <-d.closed:
		return 0, false
	default:
	}
	if d.reserved == nil {
		d.reserved = make(map[string]*inboundReservation)
	}
	if d.conns[addr] != nil || d.dials[addr] != nil {
		return 0, false
	}
	if _, ok := d.reserved[addr]; ok || len(d.conns)+len(d.dials)+len(d.reserved) >= maxTCPPeerConns {
		return 0, false
	}
	token := nextStreamConnID.Add(1)
	d.reserved[addr] = &inboundReservation{token: token, done: make(chan struct{})}
	return token, true
}

func (d *TCPDriver) releaseInbound(addr string, token uint64) {
	d.mu.Lock()
	if cur, ok := d.reserved[addr]; ok && cur.token == token {
		delete(d.reserved, addr)
		close(cur.done)
	}
	d.mu.Unlock()
}

func (d *TCPDriver) commitInbound(addr string, token uint64, conn net.Conn) bool {
	d.mu.Lock()
	cur, ok := d.reserved[addr]
	if !ok || cur.token != token {
		d.mu.Unlock()
		return false
	}
	delete(d.reserved, addr)
	select {
	case <-d.closed:
		cur.err = net.ErrClosed
		close(cur.done)
		d.mu.Unlock()
		return false
	default:
	}
	if d.conns[addr] != nil || d.dials[addr] != nil {
		close(cur.done)
		d.mu.Unlock()
		return false
	}
	tc := d.newPeerConn(addr, conn, true)
	d.conns[addr] = tc
	close(cur.done)
	d.mu.Unlock()
	go d.readConnLoop(tc)
	return true
}

func (d *TCPDriver) readConnLoop(tc *tcpPeerConn) {
	defer d.removeConn(tc.addr, tc)

	// Start inbound connections with a 4 KiB buffer and never upgrade or borrow
	// a 256 KiB batch slab until peer authentication succeeds.
	initBufSize := peerStreamBufferSize
	if tc.inbound {
		initBufSize = tcpPreAuthBufferSize
	} else {
		tc.authenticated.Store(true)
	}
	reader := bufio.NewReaderSize(tc.conn, initBufSize)
	upgraded := !tc.inbound
	var authPrefix *bytes.Reader
	first := true
	var nextReadDeadline time.Time
	ep := types.Endpoint{Proto: d.proto, Addr: tc.addr}
	var batch [maxStreamRecvBatch][]byte
	for {
		if tc.inbound && first {
			// Strict initial-frame deadline blocks slowloris / empty-connection exhaustion attacks!
			_ = tc.conn.SetReadDeadline(time.Now().Add(tcpFirstFrameTimeout))
		} else if reader.Buffered() == 0 {
			if now := time.Now(); now.After(nextReadDeadline) {
				_ = tc.conn.SetReadDeadline(now.Add(tcpIdleReadTimeout))
				nextReadDeadline = now.Add(15 * time.Second)
			}
		}
		if !upgraded && tc.authenticated.Load() {
			if reader.Buffered() > 0 {
				rem := make([]byte, reader.Buffered())
				_, _ = io.ReadFull(reader, rem)
				authPrefix = bytes.NewReader(rem)
				reader = bufio.NewReaderSize(io.MultiReader(authPrefix, tc.conn), peerStreamBufferSize)
			} else {
				reader = bufio.NewReaderSize(tc.conn, peerStreamBufferSize)
			}
			upgraded = true
		} else if authPrefix != nil && authPrefix.Len() == 0 && reader.Buffered() == 0 {
			reader.Reset(tc.conn)
			authPrefix = nil
		}
		if bh := d.batchHandler.Load(); bh != nil {
			if !tc.authenticated.Load() {
				frame, err := protocol.ReadFrame(reader)
				if err != nil {
					return
				}
				first = false
				batch[0] = frame
				(*bh)(batch[:1], ep, tc.id)
				batch[0] = nil
				continue
			}
			count, consumed, err := peekStreamFrames(reader, batch[:])
			if err != nil {
				return
			}
			first = false
			(*bh)(batch[:count], ep, tc.id)
			clear(batch[:count])
			_, _ = reader.Discard(consumed)
			if consumed > 0 {
				tc.sendBuffer.sampleRx(time.Now(), consumed)
			}
			continue
		}
		frame, err := protocol.ReadFrame(reader)
		if err != nil {
			return
		}
		first = false
		if d.onRecv != nil {
			d.onRecv(frame, ep)
		}
	}
}

func (d *TCPDriver) removeConn(addr string, tc *tcpPeerConn) {
	d.mu.Lock()
	if cur, ok := d.conns[addr]; ok && cur == tc {
		delete(d.conns, addr)
	}
	d.mu.Unlock()
	tc.close()
}

// ResetConnections closes peer streams and cancels pending dials without closing the listener.
func (d *TCPDriver) ResetConnections() {
	d.mu.Lock()
	conns := d.conns
	dials := d.dials
	reserved := d.reserved
	d.resetGen++
	d.conns = make(map[string]*tcpPeerConn)
	d.dials = make(map[string]*peerStreamDial)
	d.reserved = make(map[string]*inboundReservation)
	for _, res := range reserved {
		res.err = net.ErrClosed
		close(res.done)
	}
	d.mu.Unlock()
	for _, dial := range dials {
		dial.cancel()
	}
	for _, tc := range conns {
		tc.close()
	}
}

func (d *TCPDriver) Close() error {
	d.closeOnce.Do(func() {
		close(d.closed)
		if d.ln != nil {
			_ = d.ln.Close()
		}
		d.ResetConnections()
	})
	return nil
}
