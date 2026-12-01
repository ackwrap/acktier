package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
	"github.com/ackwrap/acktier/third_party/hysteria-bbr"
	"github.com/ackwrap/acktier/third_party/quic-go"
	"github.com/ackwrap/acktier/third_party/quic-go/http3"
)

// HY2Driver carries length-prefixed AckTier frames on a Hysteria 2 peer
// stream over QUIC/UDP.
type HY2Driver struct {
	*TCPDriver
	transport *quic.Transport
	addr      string

	closeOnce sync.Once
	closeErr  error
}

const (
	hy2InitStreamWindow = 4 * 1024 * 1024
	hy2MaxStreamWindow  = 16 * 1024 * 1024
	hy2InitConnWindow   = 8 * 1024 * 1024
	hy2MaxConnWindow    = 32 * 1024 * 1024
)

func NewHY2Driver(pconn net.PacketConn, dial StreamDialFunc, onRecv PacketHandler) (*HY2Driver, error) {
	underlay := streamDialer(dial)
	d := &HY2Driver{TCPDriver: newStreamDriver(types.ProtoHY2, nil, func(ctx context.Context, _, addr string) (net.Conn, error) {
		return dialHY2(ctx, underlay, addr)
	}, onRecv)}
	if pconn == nil {
		return d, nil
	}

	cert, err := GenerateEphemeralTLSConfig()
	if err != nil {
		return nil, err
	}
	TunePacketConnBuffers(pconn)
	d.transport = &quic.Transport{Conn: pconn}
	listener, err := d.transport.Listen(http3.ConfigureTLSConfig(cert), hy2QUICConfig(true))
	if err != nil {
		return nil, errors.Join(err, d.transport.Close(), pconn.Close())
	}
	d.addr = pconn.LocalAddr().String()
	go d.serveHY2(listener)
	return d, nil
}

func (d *HY2Driver) LocalAddr() string { return d.addr }

func (d *HY2Driver) Close() error {
	d.closeOnce.Do(func() {
		d.closeErr = d.TCPDriver.Close()
		if d.transport != nil {
			d.closeErr = errors.Join(d.closeErr, d.transport.Close(), d.transport.Conn.Close())
		}
	})
	return d.closeErr
}

func hy2QUICConfig(server bool) *quic.Config {
	cfg := &quic.Config{
		InitialStreamReceiveWindow:     hy2InitStreamWindow,
		MaxStreamReceiveWindow:         hy2MaxStreamWindow,
		InitialConnectionReceiveWindow: hy2InitConnWindow,
		MaxConnectionReceiveWindow:     hy2MaxConnWindow,
		MaxIdleTimeout:                 30 * time.Second,
		DisablePathManager:             true,
		DisablePathMTUDiscovery:        runtime.GOOS != "windows" && runtime.GOOS != "linux" && runtime.GOOS != "darwin",
		// Match the legacy transport parameters. The HY2 auth response
		// disables UDP relay, and no application datagrams are handled.
		EnableDatagrams:      true,
		MaxDatagramFrameSize: 1200,
	}
	if server {
		cfg.MaxIncomingStreams = 8
		cfg.AssumePeerMaxDatagramFrameSize = cfg.MaxDatagramFrameSize
	} else {
		cfg.MaxIncomingStreams = -1
		cfg.KeepAlivePeriod = 10 * time.Second
		cfg.OmitMaxDatagramFrameSize = true
	}
	return cfg
}

func useHY2BBR(conn *quic.Conn) {
	conn.SetCongestionControl(bbr.NewBbrSender(bbr.DefaultClock{}, bbr.GetInitialPacketSize(conn.RemoteAddr()), bbr.ProfileStandard))
}

func dialHY2(ctx context.Context, dial StreamDialFunc, addr string) (net.Conn, error) {
	udp, err := dial(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	TunePacketConnBuffers(udp)
	tr := &quic.Transport{Conn: hy2PacketConn(udp)}
	// The inner AckTier handshake verifies the authorized NodeKey.
	conn, err := tr.Dial(ctx, udp.RemoteAddr(), &tls.Config{
		ServerName:         hy2Authority,
		NextProtos:         []string{http3.NextProtoH3},
		InsecureSkipVerify: true,
	}, hy2QUICConfig(false))
	if err != nil {
		_ = tr.Close()
		_ = udp.Close()
		return nil, fmt.Errorf("HY2 handshake: %w", preferContextError(ctx, err))
	}
	useHY2BBR(conn)
	stream, err := openHY2PeerStream(ctx, conn)
	if err != nil {
		_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeGeneralProtocolError), "")
		_ = tr.Close()
		_ = udp.Close()
		return nil, fmt.Errorf("HY2 peer stream: %w", preferContextError(ctx, err))
	}
	ekm, hasEKM := exportChannelBinding(conn.ConnectionState().TLS)
	return &carrierStream{
		Conn:   newHY2ClientStreamConn(stream, conn),
		ekm:    ekm,
		hasEKM: hasEKM,
		closeSession: func() error {
			_ = closeHY2Session(conn)
			_ = tr.Close()
			return udp.Close()
		},
	}, nil
}

type hy2StreamConn struct {
	*quic.Stream
	conn *quic.Conn

	// FastOpen client streams pipeline the first write behind TCPRequest, then
	// wait for respDone before reporting the first write as succeeded so a peer
	// rejection or stalled response fails SendBatch instead of silently dropping
	// the batch.
	respDone       chan struct{}
	respErr        error
	readConfirmed  bool
	writeConfirmed atomic.Bool
	writeDeadline  atomic.Int64 // UnixNano; 0 means no write deadline.
	writeCtxMu     sync.Mutex
	writeCtx       context.Context
}

func newHY2ClientStreamConn(stream *quic.Stream, conn *quic.Conn) *hy2StreamConn {
	s := &hy2StreamConn{
		Stream:   stream,
		conn:     conn,
		respDone: make(chan struct{}),
	}
	go func() {
		s.respErr = readHY2Response(stream)
		close(s.respDone)
	}()
	return s
}

func (s *hy2StreamConn) BindWriteContext(ctx context.Context) func() {
	if s.respDone == nil || s.writeConfirmed.Load() || ctx == nil || ctx.Done() == nil {
		return nil
	}
	s.writeCtxMu.Lock()
	s.writeCtx = ctx
	s.writeCtxMu.Unlock()
	return func() {
		s.writeCtxMu.Lock()
		s.writeCtx = nil
		s.writeCtxMu.Unlock()
	}
}

func (s *hy2StreamConn) Read(p []byte) (int, error) {
	if s.respDone != nil && !s.readConfirmed {
		<-s.respDone
		if s.respErr != nil {
			return 0, s.respErr
		}
		s.readConfirmed = true
	}
	return s.Stream.Read(p)
}

func (s *hy2StreamConn) Write(p []byte) (int, error) {
	n, err := s.Stream.Write(p)
	if err != nil {
		return n, err
	}
	if s.respDone != nil && !s.writeConfirmed.Load() {
		if err := s.waitResponse(); err != nil {
			return 0, err
		}
		s.writeConfirmed.Store(true)
	}
	return n, nil
}

func (s *hy2StreamConn) waitResponse() error {
	select {
	case <-s.respDone:
		return s.respErr
	default:
	}
	s.writeCtxMu.Lock()
	ctx := s.writeCtx
	s.writeCtxMu.Unlock()
	var ctxDone <-chan struct{}
	if ctx != nil {
		ctxDone = ctx.Done()
	}
	dl := s.writeDeadline.Load()
	if dl == 0 {
		select {
		case <-s.respDone:
			return s.respErr
		case <-ctxDone:
			return ctx.Err()
		}
	}
	rem := time.Until(time.Unix(0, dl))
	if rem <= 0 {
		return os.ErrDeadlineExceeded
	}
	timer := time.NewTimer(rem)
	defer timer.Stop()
	select {
	case <-s.respDone:
		return s.respErr
	case <-ctxDone:
		return ctx.Err()
	case <-timer.C:
		return os.ErrDeadlineExceeded
	}
}

func (s *hy2StreamConn) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		s.writeDeadline.Store(0)
	} else {
		s.writeDeadline.Store(t.UnixNano())
	}
	return s.Stream.SetWriteDeadline(t)
}

func (s *hy2StreamConn) SetDeadline(t time.Time) error {
	if t.IsZero() {
		s.writeDeadline.Store(0)
	} else {
		s.writeDeadline.Store(t.UnixNano())
	}
	return s.Stream.SetDeadline(t)
}

func (s *hy2StreamConn) Close() error {
	s.Stream.CancelRead(0)
	return s.Stream.Close()
}

func (s *hy2StreamConn) LocalAddr() net.Addr  { return s.conn.LocalAddr() }
func (s *hy2StreamConn) RemoteAddr() net.Addr { return s.conn.RemoteAddr() }

func closeHY2Session(conn *quic.Conn) error {
	return conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
}
