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
	tcpPreAuthTimeout    = 10 * time.Second
	tcpIdleReadTimeout   = 90 * time.Second
	maxTCPPeerConns      = 1024
	maxTCPPreAuthInbound = 64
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
	dialTarget        string
	laneHost          string
	conn              net.Conn
	inbound           bool
	extraLane         bool
	ekm               [32]byte
	hasEKM            bool
	writersWaiting    atomic.Int32
	writeMu           sync.Mutex
	hy2WriteGate      chan struct{}
	hy2Data           *hy2StreamConn
	writer            *bufio.Writer
	nextWriteDeadline time.Time
	sendBuffer        tcpWriteBuffer
	laneStats         streamLaneTraffic
	authenticated     atomic.Bool
	preAuthSlot       bool           // protected by TCPDriver.mu
	group             *peerLaneGroup // group through probeAt are protected by TCPDriver.mu
	laneIndex         int
	expectedPeer      types.PublicKey
	laneTicket        *laneDial
	fastLane          bool // set by the dialer and signalled on the exact authenticated socket
	lastLaneReply     time.Time
	nextLaneCheck     time.Time
	probeID           uint64
	probeAt           time.Time
	rxBoundPeer       atomic.Pointer[types.PublicKey]
	txBoundPeer       atomic.Pointer[types.PublicKey]
}

func (d *TCPDriver) newPeerConn(addr string, conn net.Conn, inbound bool) *tcpPeerConn {
	tc := &tcpPeerConn{
		id:       nextStreamConnID.Add(1),
		addr:     addr,
		laneHost: streamLaneHost(addr),
		conn:     conn,
		inbound:  inbound,
	}
	if cb, ok := conn.(channelBoundConn); ok {
		tc.ekm, tc.hasEKM = cb.ChannelBinding()
	}
	if d.proto == types.ProtoTCP || d.proto == types.ProtoAnyTLS {
		tc.sendBuffer.init(conn, &d.writeBuffers)
	} else if d.proto == types.ProtoHY2 {
		tc.hy2WriteGate = make(chan struct{}, 1)
		if carrier, ok := conn.(*carrierStream); ok {
			if s, ok := carrier.Conn.(*hy2StreamConn); ok && s.datagrams {
				tc.hy2Data = s
			}
		}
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
	if s := tc.hy2Data; s != nil && tc.authenticated.Load() && (s.respDone == nil || s.writeConfirmed.Load()) {
		// The QUIC DATAGRAM queue has its own synchronization. Never hold
		// the reliable writer gate while waiting for datagram capacity.
		return tc.writeDataBatch(ctx, pkts)
	}
	return tc.sendStreamBatch(ctx, pkts)
}

func (tc *tcpPeerConn) sendStreamBatch(ctx context.Context, pkts [][]byte) (int, error) {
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
		tc.writersWaiting.Add(1)
		tc.writeMu.Lock()
		defer func() {
			tc.writeMu.Unlock()
			tc.writersWaiting.Add(-1)
		}()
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
		tc.recordFrameActivity(now, pkts[:n])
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
	onNewLane    atomic.Pointer[func(peer types.PublicKey, ep types.Endpoint, connID uint64)]
	writeBuffers tcpWriteBufferBudget
	lanes        streamLanePool

	mu             sync.RWMutex
	resetGen       uint64
	conns          map[string]*tcpPeerConn
	byID           map[uint64]*tcpPeerConn
	extraConns     int
	dials          map[string]*peerStreamDial
	reserved       map[string]*inboundReservation
	preAuthInbound int
	preAuthLimit   int
	preAuthTimeout time.Duration
	closeOnce      sync.Once
	closed         chan struct{}
}

func (d *TCPDriver) maxPreAuthLimit() int {
	if d.preAuthLimit > 0 {
		return d.preAuthLimit
	}
	return maxTCPPreAuthInbound
}

func (d *TCPDriver) authTimeout() time.Duration {
	if d.preAuthTimeout > 0 {
		return d.preAuthTimeout
	}
	return tcpPreAuthTimeout
}

func (d *TCPDriver) activePoolCountLocked() int {
	return (len(d.conns) + d.extraConns - d.preAuthInbound) + len(d.dials) + d.lanes.opening
}

func (d *TCPDriver) lookupConnLocked(addr string, connID uint64) *tcpPeerConn {
	if connID != 0 {
		tc := d.byID[connID]
		if tc != nil && (addr == "" || tc.addr == addr) {
			return tc
		}
		return nil
	}
	return d.conns[addr]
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
	tc := d.lookupConnLocked(addr, connID)
	d.mu.RUnlock()
	if tc == nil {
		return 0, net.ErrClosed
	}
	return d.sendExistingBatch(ctx, tc, pkts)
}

// StreamConnInfo returns the active connection's unique instance ID and TLS EKM channel binding.
func (d *TCPDriver) StreamConnInfo(addr string) (uint64, [32]byte, bool) {
	return d.StreamConnInfoForID(addr, 0)
}

// StreamConnInfoForID returns exact connID's unique instance ID and TLS EKM channel binding.
func (d *TCPDriver) StreamConnInfoForID(addr string, connID uint64) (uint64, [32]byte, bool) {
	if !d.supportsStreamBinding() {
		return 0, [32]byte{}, false
	}
	d.mu.RLock()
	tc := d.lookupConnLocked(addr, connID)
	d.mu.RUnlock()
	if tc == nil || !tc.hasEKM {
		return 0, [32]byte{}, false
	}
	return tc.id, tc.ekm, true
}

// BindPeerRx binds the remote peer's identity for inbound PacketMeshBound frames on exact connID.
// MarkAuthenticated marks the stream connection as peer-authenticated so
// readConnLoop may safely upgrade from the 4 KiB pre-auth buffer to the 256 KiB
// batch buffer and promote the connection out of the pre-auth inbound quota.
func (d *TCPDriver) MarkAuthenticated(addr string, connID uint64) {
	if connID == 0 {
		return
	}
	d.mu.RLock()
	current := d.lookupConnLocked(addr, connID)
	done := current == nil || !current.preAuthSlot && current.authenticated.Load()
	d.mu.RUnlock()
	if done {
		return
	}
	var overflow *tcpPeerConn
	d.mu.Lock()
	tc := d.lookupConnLocked(addr, connID)
	if tc != nil {
		if tc.preAuthSlot {
			if d.activePoolCountLocked() >= maxTCPPeerConns {
				d.detachConnLocked(tc)
				overflow = tc
			} else {
				d.preAuthInbound--
				tc.preAuthSlot = false
				tc.authenticated.Store(true)
			}
		} else {
			tc.authenticated.Store(true)
		}
	}
	d.mu.Unlock()
	if overflow != nil {
		overflow.close()
	}
}

func (d *TCPDriver) BindPeerRx(addr string, connID uint64, peer types.PublicKey) bool {
	if !d.supportsStreamBinding() || connID == 0 || peer.IsZero() {
		return false
	}
	d.mu.RLock()
	tc := d.lookupConnLocked(addr, connID)
	d.mu.RUnlock()
	if tc == nil || !tc.hasEKM {
		return false
	}
	bound := false
	if cur := tc.rxBoundPeer.Load(); cur != nil {
		bound = *cur == peer
	} else {
		k := peer
		if tc.rxBoundPeer.CompareAndSwap(nil, &k) {
			bound = true
		} else {
			cur := tc.rxBoundPeer.Load()
			bound = cur != nil && *cur == peer
		}
	}
	return bound
}

// BindPeerTx marks exact connID as mutually confirmed for outbound PacketMeshBound frames to peer.
// Requires rxBoundPeer to already match peer on the same connection instance.
func (d *TCPDriver) BindPeerTx(addr string, connID uint64, peer types.PublicKey) bool {
	if !d.supportsStreamBinding() || connID == 0 || peer.IsZero() {
		return false
	}
	d.mu.RLock()
	tc := d.lookupConnLocked(addr, connID)
	d.mu.RUnlock()
	if tc == nil || !tc.hasEKM {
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
	tc := d.lookupConnLocked(addr, connID)
	d.mu.RUnlock()
	if tc == nil || !tc.hasEKM {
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

// IsConnTxBound reports whether exact connID is mutually bound (rx & tx) to peer.
func (d *TCPDriver) IsConnTxBound(addr string, connID uint64, peer types.PublicKey) bool {
	if !d.supportsStreamBinding() || connID == 0 || peer.IsZero() {
		return false
	}
	d.mu.RLock()
	tc := d.lookupConnLocked(addr, connID)
	d.mu.RUnlock()
	if tc == nil || !tc.hasEKM {
		return false
	}
	rx := tc.rxBoundPeer.Load()
	tx := tc.txBoundPeer.Load()
	return rx != nil && *rx == peer && tx != nil && *tx == peer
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
	tc := d.lookupConnLocked(addr, connID)
	d.mu.RUnlock()
	if tc == nil || !tc.hasEKM {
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
	if (!d.supportsStreamBinding() && !d.supportsMultiLane()) || peer.IsZero() {
		return
	}
	var toClose []*tcpPeerConn
	d.mu.Lock()
	if g := d.lanes.byPeer[peer]; g != nil && g.pending != nil {
		for t := range g.pending {
			d.finishLaneDialLocked(g, t)
		}
	}
	for _, tc := range d.byID {
		rx := tc.rxBoundPeer.Load()
		tx := tc.txBoundPeer.Load()
		if (rx != nil && *rx == peer) || (tx != nil && *tx == peer) || tc.expectedPeer == peer {
			d.detachConnLocked(tc)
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
		proto:    proto,
		ln:       ln,
		dial:     streamDialer(dial),
		onRecv:   onRecv,
		conns:    make(map[string]*tcpPeerConn),
		byID:     make(map[uint64]*tcpPeerConn),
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
		if d.activePoolCountLocked() >= maxTCPPeerConns {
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
			dial.conn.dialTarget = addr
			d.conns[addr] = dial.conn
			d.byID[dial.conn.id] = dial.conn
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
	if _, ok := d.reserved[addr]; ok || d.dials[addr] != nil ||
		d.preAuthInbound+len(d.reserved) >= d.maxPreAuthLimit() ||
		d.activePoolCountLocked() >= maxTCPPeerConns {
		d.mu.Unlock()
		return false
	}
	tc := d.newPeerConn(addr, conn, true)
	tc.preAuthSlot = true
	d.preAuthInbound++
	d.conns[addr] = tc
	d.byID[tc.id] = tc
	d.mu.Unlock()
	go d.readConnLoop(tc)
	return true
}

// reserveInbound claims an inbound pre-auth pool slot for addr before the transport
// writes its protocol-level acceptance response, avoiding holding d.mu across
// network I/O. It uses an isolated pre-auth quota so unauthenticated floods cannot
// starve outbound dials or authenticated peer slots. Every ok return carries a
// unique token invalidated by ResetConnections and must be paired with commitInbound
// or releaseInbound.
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
	if _, ok := d.reserved[addr]; ok ||
		d.preAuthInbound+len(d.reserved) >= d.maxPreAuthLimit() ||
		d.activePoolCountLocked() >= maxTCPPeerConns {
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
	tc.preAuthSlot = true
	d.preAuthInbound++
	d.conns[addr] = tc
	d.byID[tc.id] = tc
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
	var authDeadline time.Time
	if tc.inbound {
		initBufSize = tcpPreAuthBufferSize
		authDeadline = time.Now().Add(d.authTimeout())
		_ = tc.conn.SetReadDeadline(authDeadline)
	} else {
		tc.authenticated.Store(true)
	}
	reader := bufio.NewReaderSize(tc.conn, initBufSize)
	upgraded := !tc.inbound
	var authPrefix *bytes.Reader
	first := true
	var nextReadDeadline time.Time
	ep := types.Endpoint{Proto: d.proto, Addr: tc.addr}
	if tc.hy2Data != nil {
		go d.readHY2Datagrams(tc, ep)
	}
	var batch [maxStreamRecvBatch][]byte
	for {
		authed := tc.authenticated.Load()
		if !authed {
			now := time.Now()
			if !now.Before(authDeadline) {
				return
			}
			// Enforce a non-renewable deadline until peer authentication succeeds.
			// First-frame timeout stays stricter if shorter than the remaining auth window.
			deadline := authDeadline
			if first {
				if firstLimit := now.Add(tcpFirstFrameTimeout); firstLimit.Before(deadline) {
					deadline = firstLimit
				}
			}
			_ = tc.conn.SetReadDeadline(deadline)
		} else if !upgraded {
			if reader.Buffered() > 0 {
				rem := make([]byte, reader.Buffered())
				_, _ = io.ReadFull(reader, rem)
				authPrefix = bytes.NewReader(rem)
				reader = bufio.NewReaderSize(io.MultiReader(authPrefix, tc.conn), peerStreamBufferSize)
			} else {
				reader = bufio.NewReaderSize(tc.conn, peerStreamBufferSize)
			}
			upgraded = true
			nextReadDeadline = time.Time{}
		}
		if authed && reader.Buffered() == 0 {
			if now := time.Now(); now.After(nextReadDeadline) {
				_ = tc.conn.SetReadDeadline(now.Add(tcpIdleReadTimeout))
				nextReadDeadline = now.Add(15 * time.Second)
			}
		}
		if authPrefix != nil && authPrefix.Len() == 0 && reader.Buffered() == 0 {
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
				d.observeInboundFrames(tc, batch[:1])
				(*bh)(batch[:1], ep, tc.id)
				batch[0] = nil
				continue
			}
			count, consumed, err := peekStreamFrames(reader, batch[:])
			if err != nil {
				return
			}
			first = false
			d.observeInboundFrames(tc, batch[:count])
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
		batch[0] = frame
		d.observeInboundFrames(tc, batch[:1])
		batch[0] = nil
		if d.onRecv != nil {
			d.onRecv(frame, ep)
		}
	}
}

func (d *TCPDriver) removeConn(addr string, tc *tcpPeerConn) {
	d.mu.Lock()
	d.detachConnLocked(tc)
	d.mu.Unlock()
	tc.close()
}

func (d *TCPDriver) detachConnLocked(tc *tcpPeerConn) {
	if d.byID[tc.id] != tc {
		return
	}
	delete(d.byID, tc.id)
	if tc.preAuthSlot {
		d.preAuthInbound--
		tc.preAuthSlot = false
	}
	if tc.extraLane {
		d.extraConns--
		tc.extraLane = false
	}
	if d.conns[tc.addr] == tc {
		delete(d.conns, tc.addr)
		if g := tc.group; g != nil && !tc.inbound {
			for _, other := range g.conns {
				if other.extraLane && other.dialTarget == tc.addr {
					d.conns[tc.addr] = other
					other.extraLane = false
					d.extraConns--
					break
				}
			}
		}
	}
	d.forgetLaneLocked(tc)
}

// ResetConnections closes peer streams and cancels pending dials without closing the listener.
func (d *TCPDriver) ResetConnections() {
	d.mu.Lock()
	for _, g := range d.lanes.byPeer {
		for t := range g.pending {
			d.finishLaneDialLocked(g, t)
		}
	}
	d.lanes.byPeer = nil
	byID := d.byID
	dials := d.dials
	reserved := d.reserved
	d.resetGen++
	d.conns = make(map[string]*tcpPeerConn)
	d.byID = make(map[uint64]*tcpPeerConn)
	d.extraConns = 0
	d.dials = make(map[string]*peerStreamDial)
	d.reserved = make(map[string]*inboundReservation)
	d.preAuthInbound = 0
	for _, tc := range byID {
		tc.preAuthSlot = false
		tc.group = nil
	}
	for _, res := range reserved {
		res.err = net.ErrClosed
		close(res.done)
	}
	d.mu.Unlock()
	for _, dial := range dials {
		dial.cancel()
	}
	for _, tc := range byID {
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
