package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"

	hyclient "github.com/apernet/hysteria/core/v2/client"
	hyserver "github.com/apernet/hysteria/core/v2/server"

	"github.com/ackwrap/acktier/pkg/types"
)

// HY2Driver carries length-prefixed AckTier frames on a full Hysteria 2
// stream, over QUIC/UDP. The upstream server never opens target sockets.
type HY2Driver struct {
	*TCPDriver
	server hyserver.Server
	addr   string

	closeOnce sync.Once
	closeErr  error
}

func NewHY2Driver(pconn net.PacketConn, dial StreamDialFunc, onRecv PacketHandler) (*HY2Driver, error) {
	cert, err := GenerateEphemeralTLSConfig()
	if err != nil {
		return nil, err
	}
	underlay := streamDialer(dial)
	d := &HY2Driver{TCPDriver: newStreamDriver(types.ProtoHY2, nil, func(ctx context.Context, _, addr string) (net.Conn, error) {
		return dialHY2(ctx, underlay, addr)
	}, onRecv)}
	if pconn == nil {
		return d, nil
	}
	inbound := &hy2Inbound{streams: d.TCPDriver, pending: make(map[string]string)}
	d.addr = pconn.LocalAddr().String()
	d.server, err = hyserver.NewServer(&hyserver.Config{
		TLSConfig:             hyserver.TLSConfig{Certificates: cert.Certificates},
		QUICConfig:            hyserver.QUICConfig{MaxIncomingStreams: 8},
		Conn:                  pconn,
		RequestHook:           hy2RequestHook{inbound},
		Outbound:              inbound,
		EventLogger:           inbound,
		Authenticator:         inbound,
		DisableUDP:            true, // AckTier frames use the bidirectional stream.
		IgnoreClientBandwidth: true,
	})
	if err != nil {
		return nil, err
	}
	go func() { _ = d.server.Serve() }()
	return d, nil
}

func (d *HY2Driver) LocalAddr() string { return d.addr }

func (d *HY2Driver) Close() error {
	d.closeOnce.Do(func() {
		d.closeErr = d.TCPDriver.Close()
		if d.server != nil {
			d.closeErr = errors.Join(d.closeErr, d.server.Close())
		}
	})
	return d.closeErr
}

func dialHY2(ctx context.Context, dial StreamDialFunc, addr string) (net.Conn, error) {
	udp, err := dial(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = udp.Close() })
	defer stop()
	client, _, err := hyclient.NewClient(&hyclient.Config{
		ServerAddr:  udp.RemoteAddr(),
		ConnFactory: connectedPacketConn{udp},
		Auth:        peerCarrierAuth,
		// No credential with security significance is sent before the
		// inner AckTier handshake, which verifies the authorized NodeKey.
		TLSConfig: hyclient.TLSConfig{InsecureSkipVerify: true},
	})
	if err != nil {
		_ = udp.Close()
		return nil, fmt.Errorf("HY2 handshake: %w", preferContextError(ctx, err))
	}
	stream, err := client.TCP(peerCarrierService)
	if !stop() {
		err = preferContextError(ctx, err)
	}
	if err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("HY2 peer stream: %w", err)
	}
	return &carrierStream{Conn: stream, closeSession: client.Close}, nil
}

// Use the underlay's destination-bound UDP socket. The upstream QUIC stack
// gets the PacketConn interface without opening an unmanaged socket.
type connectedPacketConn struct{ net.Conn }

func (p connectedPacketConn) New(net.Addr) (net.PacketConn, error) { return p, nil }

func (p connectedPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := p.Read(b)
	return n, p.RemoteAddr(), err
}

func (p connectedPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if addr == nil || addr.String() != p.RemoteAddr().String() {
		return 0, errors.New("HY2 datagram destination changed")
	}
	return p.Write(b)
}

// Hysteria reports the actual remote address in TCPRequest, immediately
// before calling Outbound.TCP. Give accepted requests a server-generated
// key so concurrent streams cannot associate with another peer's address.
type hy2Inbound struct {
	streams *TCPDriver
	next    atomic.Uint64
	mu      sync.Mutex
	pending map[string]string
}

func (h *hy2Inbound) Authenticate(_ net.Addr, auth string, _ uint64) (bool, string) {
	return auth == peerCarrierAuth, peerCarrierAuth
}

func (h *hy2Inbound) TCPRequest(addr net.Addr, _, key string) {
	h.mu.Lock()
	h.pending[key] = addr.String()
	h.mu.Unlock()
}

func (h *hy2Inbound) TCP(key string) (net.Conn, error) {
	h.mu.Lock()
	addr, ok := h.pending[key]
	delete(h.pending, key)
	h.mu.Unlock()
	if !ok {
		return nil, errors.New("unrecognized HY2 peer stream")
	}
	inbound, outbound := net.Pipe()
	if !h.streams.acceptConn(addr, inbound) {
		_ = inbound.Close()
		_ = outbound.Close()
		return nil, errors.New("HY2 connection pool unavailable")
	}
	return outbound, nil
}

// RequestHook and Outbound both define a TCP method with different
// signatures, so the request hook is exposed through a separate view.
type hy2RequestHook struct{ inbound *hy2Inbound }

func (hy2RequestHook) Check(isUDP bool, _ string) bool { return !isUDP }

func (h hy2RequestHook) TCP(_ hyserver.HyStream, target *string) ([]byte, error) {
	if *target != peerCarrierService {
		return nil, errors.New("unsupported HY2 destination")
	}
	*target = strconv.FormatUint(h.inbound.next.Add(1), 10)
	return nil, nil
}

func (hy2RequestHook) UDP([]byte, *string) error { return errors.New("HY2 UDP relay is disabled") }

func (*hy2Inbound) UDP(string) (hyserver.UDPConn, error) {
	return nil, errors.New("HY2 UDP relay is disabled")
}

func (*hy2Inbound) CheckUDP(string) error                       { return errors.New("HY2 UDP relay is disabled") }
func (*hy2Inbound) Connect(net.Addr, string, uint64)            {}
func (*hy2Inbound) Disconnect(net.Addr, string, error)          {}
func (*hy2Inbound) TCPError(net.Addr, string, string, error)    {}
func (*hy2Inbound) UDPRequest(net.Addr, string, uint32, string) {}
func (*hy2Inbound) UDPError(net.Addr, string, uint32, error)    {}
