package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/ackwrap/acktier/pkg/types"
	anytls "github.com/ackwrap/acktier/third_party/sing-anytls"
	"github.com/ackwrap/acktier/third_party/sing-anytls/padding"
)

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
	server, err := anytls.NewService(anytls.ServiceConfig{
		Users:         []anytls.User{{Name: "peer", Password: peerCarrierAuth}},
		PaddingScheme: padding.DefaultPaddingScheme,
		Handler:       anyTLSInbound{streams},
		Logger:        logger.NOP(),
	})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	d := &AnyTLSDriver{TCPDriver: streams, ln: ln, cancel: cancel}
	if ln != nil {
		d.wg.Go(func() { d.acceptSessions(ctx, cert, server) })
	}
	return d, nil
}

func (d *AnyTLSDriver) LocalAddr() string {
	if d.ln != nil {
		return d.ln.Addr().String()
	}
	return ""
}

func (d *AnyTLSDriver) acceptSessions(ctx context.Context, cert *tls.Config, server *anytls.Service) {
	slots := make(chan struct{}, maxTCPPeerConns)
	for {
		raw, err := d.ln.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			d.wg.Go(func() {
				defer func() { <-slots }()
				defer raw.Close()
				stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
				defer stop()
				_ = raw.SetDeadline(time.Now().Add(tcpFirstFrameTimeout))
				conn := tls.Server(raw, cert)
				if err := conn.HandshakeContext(ctx); err != nil {
					return
				}
				ekm, hasEKM := exportChannelBinding(conn.ConnectionState())
				sessionCtx := context.WithValue(ctx, anyTLSConnKey{}, &anyTLSConn{raw: raw, ekm: ekm, hasEKM: hasEKM})
				_ = server.NewConnection(sessionCtx, conn, M.ParseSocksaddr(raw.RemoteAddr().String()), nil)
			})
		default:
			_ = raw.Close()
		}
	}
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

type anyTLSConnKey struct{}

type anyTLSConn struct {
	raw      net.Conn
	ekm      [32]byte
	hasEKM   bool
	accepted atomic.Bool
}

type anyTLSInbound struct{ streams *TCPDriver }

func (h anyTLSInbound) NewConnectionEx(ctx context.Context, stream net.Conn, _, target M.Socksaddr, _ N.CloseHandlerFunc) {
	session := ctx.Value(anyTLSConnKey{}).(*anyTLSConn)
	if target.String() != peerCarrierService || !session.accepted.CompareAndSwap(false, true) {
		_ = stream.Close()
		return
	}
	_ = session.raw.SetDeadline(time.Time{})
	conn := &carrierStream{
		Conn:   stream,
		socket: session.raw,
		ekm:    session.ekm,
		hasEKM: session.hasEKM,
		closeSession: func() error {
			return errors.Join(session.raw.Close(), stream.Close())
		},
	}
	if !h.streams.acceptConn(session.raw.RemoteAddr().String(), conn) {
		_ = conn.Close()
	}
}

func dialAnyTLS(ctx context.Context, dial StreamDialFunc, cert *tls.Config, addr string) (net.Conn, error) {
	raw, err := dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	conn := tls.Client(raw, cert)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("AnyTLS handshake: %w", err)
	}
	ekm, hasEKM := exportChannelBinding(conn.ConnectionState())
	client, err := anytls.NewClient(context.Background(), anytls.ClientConfig{
		Password:     peerCarrierAuth,
		Logger:       logger.NOP(),
		DisableReuse: true, // AckTier already reuses this one peer stream.
		DialOut:      func(context.Context) (net.Conn, error) { return conn, nil },
	})
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	stream, err := client.CreateProxy(ctx, M.ParseSocksaddr(peerCarrierService))
	if !stop() {
		err = preferContextError(ctx, err)
	}
	if err != nil {
		_ = raw.Close()
		_ = client.Close()
		return nil, fmt.Errorf("AnyTLS peer stream: %w", err)
	}
	return &carrierStream{
		Conn:   stream,
		socket: raw,
		ekm:    ekm,
		hasEKM: hasEKM,
		closeSession: func() error {
			_ = raw.Close()
			return client.Close()
		},
	}, nil
}
