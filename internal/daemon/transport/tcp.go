package transport

import (
	"bufio"
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	tcpFirstFrameTimeout = 5 * time.Second
	tcpIdleReadTimeout   = 90 * time.Second
	maxTCPPeerConns      = 512
	peerStreamBufferSize = 64 << 10
)

// StreamDialFunc dials a stream connection (TCP or in-memory test pipe).
type StreamDialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

type tcpPeerConn struct {
	addr              string
	conn              net.Conn
	inbound           bool
	writeMu           sync.Mutex
	writer            *bufio.Writer
	nextWriteDeadline time.Time
}

type peerStreamDial struct {
	done   chan struct{}
	cancel context.CancelFunc
	conn   *tcpPeerConn
	err    error
}

func (tc *tcpPeerConn) sendBatch(ctx context.Context, pkts [][]byte) (int, error) {
	tc.writeMu.Lock()
	defer tc.writeMu.Unlock()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	now := time.Now()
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
	n, err := protocol.WriteFrames(tc.writer, pkts)
	if err != nil && err != protocol.ErrFrameTooLarge {
		_ = tc.conn.Close()
	}
	return n, err
}

// TCPDriver multiplexes length-prefixed wire frames over pooled full-duplex TCP connections.
type TCPDriver struct {
	proto  types.TransportProto
	ln     net.Listener
	dial   StreamDialFunc
	onRecv PacketHandler

	mu        sync.RWMutex
	conns     map[string]*tcpPeerConn
	dials     map[string]*peerStreamDial
	closeOnce sync.Once
	closed    chan struct{}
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
		conns:  make(map[string]*tcpPeerConn),
		dials:  make(map[string]*peerStreamDial),
		closed: make(chan struct{}),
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
	d.mu.Lock()
	select {
	case <-d.closed:
		d.mu.Unlock()
		return nil, net.ErrClosed
	default:
	}
	if tc := d.conns[addr]; tc != nil {
		d.mu.Unlock()
		return tc, nil
	}
	if dial := d.dials[addr]; dial != nil {
		d.mu.Unlock()
		select {
		case <-dial.done:
			return dial.conn, dial.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if len(d.conns)+len(d.dials) >= maxTCPPeerConns {
		d.mu.Unlock()
		return nil, errors.New("peer connection pool at capacity")
	}
	dialCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	dial := &peerStreamDial{done: make(chan struct{}), cancel: cancel}
	d.dials[addr] = dial
	d.mu.Unlock()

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
			dial.conn = &tcpPeerConn{addr: addr, conn: conn}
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
	return d.acceptConnWith(addr, func() net.Conn { return conn })
}

// acceptConnWith only creates the connection after checking admission. open
// must not block: it runs while the pool is locked.
func (d *TCPDriver) acceptConnWith(addr string, open func() net.Conn) bool {
	d.mu.Lock()
	select {
	case <-d.closed:
		d.mu.Unlock()
		return false
	default:
	}
	if d.conns[addr] != nil || len(d.conns)+len(d.dials) >= maxTCPPeerConns {
		d.mu.Unlock()
		return false
	}
	tc := &tcpPeerConn{addr: addr, conn: open(), inbound: true}
	d.conns[addr] = tc
	d.mu.Unlock()
	go d.readConnLoop(tc)
	return true
}

func (d *TCPDriver) readConnLoop(tc *tcpPeerConn) {
	defer d.removeConn(tc.addr, tc)

	reader := bufio.NewReaderSize(tc.conn, peerStreamBufferSize)
	first := true
	var nextReadDeadline time.Time
	for {
		if tc.inbound && first {
			// Strict initial-frame deadline blocks slowloris / empty-connection exhaustion attacks!
			_ = tc.conn.SetReadDeadline(time.Now().Add(tcpFirstFrameTimeout))
		} else {
			if now := time.Now(); now.After(nextReadDeadline) {
				_ = tc.conn.SetReadDeadline(now.Add(tcpIdleReadTimeout))
				nextReadDeadline = now.Add(15 * time.Second)
			}
		}
		frame, err := protocol.ReadFrame(reader)
		if err != nil {
			return
		}
		first = false
		if d.onRecv != nil {
			d.onRecv(frame, types.Endpoint{
				Proto: d.proto,
				Addr:  tc.addr,
			})
		}
	}
}

func (d *TCPDriver) removeConn(addr string, tc *tcpPeerConn) {
	d.mu.Lock()
	if cur, ok := d.conns[addr]; ok && cur == tc {
		delete(d.conns, addr)
	}
	d.mu.Unlock()
	_ = tc.conn.Close()
}

// ResetConnections closes peer streams and cancels pending dials without closing the listener.
func (d *TCPDriver) ResetConnections() {
	d.mu.Lock()
	conns := d.conns
	dials := d.dials
	d.conns = make(map[string]*tcpPeerConn)
	d.dials = make(map[string]*peerStreamDial)
	d.mu.Unlock()
	for _, dial := range dials {
		dial.cancel()
	}
	for _, tc := range conns {
		_ = tc.conn.Close()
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
