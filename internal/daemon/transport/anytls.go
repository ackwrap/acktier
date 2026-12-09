package transport

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

const anyTLSAuthenticatedReadBufSize = 64 << 10

// anyTLSBufferedConn coalesces raw socket reads beneath crypto/tls after stream
// authentication so multiple 16 KiB TLS records arrive in a single OS Read call
// without allocating large buffers for unauthenticated probes.
type anyTLSBufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *anyTLSBufferedConn) Read(p []byte) (int, error) {
	if c.r != nil {
		return c.r.Read(p)
	}
	return c.Conn.Read(p)
}

func (c *anyTLSBufferedConn) enableReadBuffer() {
	if c.r == nil {
		c.r = bufio.NewReaderSize(c.Conn, anyTLSAuthenticatedReadBufSize)
	}
}

// AnyTLSDriver carries length-prefixed AckTier frames inside a standard
// AnyTLS session. Its only destination is the built-in AckTier stream.
type AnyTLSDriver struct {
	*TCPDriver
	ln      net.Listener
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	closing sync.Once
}

func NewAnyTLSDriver(ln net.Listener, dial StreamDialFunc, onRecv PacketHandler) (*AnyTLSDriver, error) {
	cert, err := GenerateEphemeralTLSConfig()
	if err != nil {
		return nil, err
	}
	underlay := streamDialer(dial)
	streams := newStreamDriver(types.ProtoAnyTLS, nil, func(ctx context.Context, _, addr string) (net.Conn, error) {
		return dialAnyTLS(ctx, underlay, cert, addr)
	}, onRecv)
	ctx, cancel := context.WithCancel(context.Background())
	d := &AnyTLSDriver{TCPDriver: streams, ln: ln, cancel: cancel}
	if ln != nil {
		d.wg.Go(func() { d.acceptSessions(ctx, cert) })
	}
	return d, nil
}

func (d *AnyTLSDriver) LocalAddr() string {
	if d.ln != nil {
		return d.ln.Addr().String()
	}
	return ""
}

func (d *AnyTLSDriver) acceptSessions(ctx context.Context, cert *tls.Config) {
	slots := make(chan struct{}, maxTCPPeerConns)
	for {
		raw, err := d.ln.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			d.wg.Go(func() {
				d.acceptSession(ctx, raw, cert, func() { <-slots })
			})
		default:
			_ = raw.Close()
		}
	}
}

func (d *AnyTLSDriver) acceptSession(ctx context.Context, raw net.Conn, cert *tls.Config, release func()) {
	closeSession := func() error {
		defer release()
		_ = raw.SetDeadline(time.Now())
		return raw.Close()
	}
	installed := false
	defer func() {
		if !installed {
			_ = closeSession()
		}
	}()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	if err := raw.SetDeadline(time.Now().Add(tcpFirstFrameTimeout)); err != nil {
		return
	}
	bufRaw := &anyTLSBufferedConn{Conn: raw}
	conn := tls.Server(bufRaw, cert)
	if err := conn.HandshakeContext(ctx); err != nil {
		return
	}
	stream, err := acceptAnyTLSStream(conn)
	if err != nil || !stop() {
		return
	}
	bufRaw.enableReadBuffer()
	if err := raw.SetDeadline(time.Time{}); err != nil {
		return
	}
	ekm, hasEKM := exportChannelBinding(conn.ConnectionState())
	installed = d.acceptConn(raw.RemoteAddr().String(), &carrierStream{
		Conn:         stream,
		socket:       raw,
		ekm:          ekm,
		hasEKM:       hasEKM,
		closeSession: closeSession,
	})
}

func (d *AnyTLSDriver) Close() error {
	d.closing.Do(func() {
		d.cancel()
		if d.ln != nil {
			_ = d.ln.Close()
		}
		_ = d.TCPDriver.Close()
		d.wg.Wait()
	})
	return nil
}

func dialAnyTLS(ctx context.Context, dial StreamDialFunc, cert *tls.Config, addr string) (net.Conn, error) {
	raw, err := dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	bufRaw := &anyTLSBufferedConn{Conn: raw}
	conn := tls.Client(bufRaw, cert)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("AnyTLS handshake: %w", err)
	}
	ekm, hasEKM := exportChannelBinding(conn.ConnectionState())
	stream, err := openAnyTLSStream(conn)
	if !stop() {
		err = preferContextError(ctx, err)
	}
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("AnyTLS peer stream: %w", err)
	}
	bufRaw.enableReadBuffer()
	return &carrierStream{
		Conn:   stream,
		socket: raw,
		ekm:    ekm,
		hasEKM: hasEKM,
		closeSession: func() error {
			_ = raw.SetDeadline(time.Now())
			return raw.Close()
		},
	}, nil
}
