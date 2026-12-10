package transport

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/third_party/quic-go"
	"github.com/ackwrap/acktier/third_party/quic-go/http3"
)

const (
	hy2Authority  = "hysteria"
	hy2AuthPath   = "/auth"
	hy2AuthStatus = 233
	hy2AuthURL    = "https://" + hy2Authority + hy2AuthPath

	hy2AuthHeader    = "Hysteria-Auth"
	hy2RxHeader      = "Hysteria-CC-RX"
	hy2UDPHeader     = "Hysteria-UDP"
	hy2DataHeader    = "Acktier-Data-Datagram"
	hy2FlowHeader    = "Acktier-Flow-Hints"
	hy2PaddingHeader = "Hysteria-Padding"
)

func openHY2PeerStream(ctx context.Context, conn *quic.Conn) (*hy2StreamConn, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, hy2AuthURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set(hy2AuthHeader, peerCarrierAuth)
	req.Header.Set(hy2DataHeader, "1")
	req.Header.Set(hy2FlowHeader, "1")
	req.Header.Set(hy2RxHeader, "0")
	req.Header.Set(hy2PaddingHeader, string(appendHY2Padding(nil, 256, 2048)))
	h3 := (&http3.Transport{MaxResponseHeaderBytes: 16 << 10}).NewClientConn(conn)
	resp, err := h3.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != hy2AuthStatus {
		return nil, fmt.Errorf("HY2 auth returned HTTP %d", resp.StatusCode)
	}

	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	// FastOpen: send the HY2 TCPRequest immediately and defer reading the
	// server's TCPResponse to the first Read so AckTier's handshake packet
	// pipelines in the same flight (saving 1 RTT).
	stop := context.AfterFunc(ctx, func() { _ = stream.SetDeadline(time.Now()) })
	defer stop()
	if err := writeHY2Request(stream, peerCarrierService); err != nil {
		return nil, err
	}
	if !stop() {
		return nil, ctx.Err()
	}
	s := newHY2ClientStreamConn(stream, conn)
	s.datagrams = resp.Header.Get(hy2DataHeader) == "1" && conn.ConnectionState().SupportsDatagrams.Remote
	s.flowHints = resp.Header.Get(hy2FlowHeader) == "1"
	return s, nil
}

func (d *HY2Driver) serveHY2(listener *quic.Listener) {
	slots := make(chan struct{}, maxTCPPeerConns)
	for {
		conn, err := listener.Accept(context.Background())
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				d.serveHY2Session(conn)
			}()
		default:
			_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeExcessiveLoad), "")
		}
	}
}

func (d *HY2Driver) serveHY2Session(conn *quic.Conn) {
	session := &hy2ServerSession{conn: conn, streams: d.TCPDriver}
	authTimer := time.AfterFunc(tcpFirstFrameTimeout, func() {
		if !session.claimed.Load() {
			_ = closeHY2Session(conn)
		}
	})
	session.authTimer = authTimer
	defer authTimer.Stop()
	h3 := http3.Server{
		Handler:          session,
		StreamDispatcher: session.dispatch,
		MaxHeaderBytes:   16 << 10,
	}
	_ = h3.ServeQUICConn(conn)
	_ = closeHY2Session(conn)
}

type hy2ServerSession struct {
	conn      *quic.Conn
	streams   *TCPDriver
	authTimer *time.Timer

	configure     sync.Once
	authenticated atomic.Bool
	datagrams     atomic.Bool
	flowHints     atomic.Bool
	claimed       atomic.Bool
}

func (s *hy2ServerSession) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.Host != hy2Authority || r.URL.Path != hy2AuthPath ||
		r.Header.Get(hy2AuthHeader) != peerCarrierAuth {
		http.NotFound(w, r)
		return
	}
	s.configure.Do(func() {
		useHY2BBR(s.conn)
		s.datagrams.Store(r.Header.Get(hy2DataHeader) == "1" && s.conn.ConnectionState().SupportsDatagrams.Remote)
		s.flowHints.Store(r.Header.Get(hy2FlowHeader) == "1")
		s.authenticated.Store(true)
	})
	if s.datagrams.Load() {
		w.Header().Set(hy2DataHeader, "1")
		if s.flowHints.Load() {
			w.Header().Set(hy2FlowHeader, "1")
		}
	}
	w.Header().Set(hy2UDPHeader, "false")
	w.Header().Set(hy2RxHeader, "auto")
	w.Header().Set(hy2PaddingHeader, string(appendHY2Padding(nil, 256, 2048)))
	w.WriteHeader(hy2AuthStatus)
}

func (s *hy2ServerSession) dispatch(frame http3.FrameType, stream *quic.Stream, peekErr error) (bool, error) {
	if peekErr != nil || frame != hy2TCPRequest {
		return false, nil
	}
	if !s.authenticated.Load() {
		return true, errors.New("HY2 peer stream before auth")
	}
	return true, s.acceptPeerStream(stream)
}

func (s *hy2ServerSession) acceptPeerStream(stream *quic.Stream) error {
	// The dispatcher peeks at the frame type without advancing the stream.
	_ = stream.SetDeadline(time.Now().Add(tcpFirstFrameTimeout))
	target, err := readHY2Request(stream)
	if err != nil {
		return err
	}
	if target != peerCarrierService || !s.claimed.CompareAndSwap(false, true) {
		if err := writeHY2Response(stream, 1, "unsupported HY2 peer stream"); err != nil {
			return err
		}
		stream.CancelRead(0)
		return stream.Close()
	}
	addr := s.conn.RemoteAddr().String()
	reserveToken, ok := s.streams.reserveInbound(addr)
	if !ok {
		s.claimed.Store(false)
		if err := writeHY2Response(stream, 1, "HY2 peer pool unavailable"); err != nil {
			return err
		}
		stream.CancelRead(0)
		return stream.Close()
	}
	if s.authTimer != nil {
		s.authTimer.Stop()
	}
	if err := writeHY2Response(stream, 0, ""); err != nil {
		s.streams.releaseInbound(addr, reserveToken)
		_ = closeHY2Session(s.conn)
		return err
	}
	if err := stream.SetDeadline(time.Time{}); err != nil {
		s.streams.releaseInbound(addr, reserveToken)
		_ = closeHY2Session(s.conn)
		return err
	}

	ekm, hasEKM := exportChannelBinding(s.conn.ConnectionState().TLS)
	conn := &carrierStream{
		Conn:         &hy2StreamConn{Stream: stream, conn: s.conn, datagrams: s.datagrams.Load(), flowHints: s.flowHints.Load()},
		ekm:          ekm,
		hasEKM:       hasEKM,
		closeSession: func() error { return closeHY2Session(s.conn) },
	}
	if !s.streams.commitInbound(addr, reserveToken, conn) {
		_ = conn.Close()
	}
	return nil
}
