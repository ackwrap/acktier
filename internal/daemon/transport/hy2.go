package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/ackwrap/acktier/pkg/types"
	hyclient "github.com/ackwrap/acktier/third_party/hysteria/client"
	hyserver "github.com/ackwrap/acktier/third_party/hysteria/server"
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

const (
	hy2InitStreamWindow = 4 * 1024 * 1024
	hy2MaxStreamWindow  = 16 * 1024 * 1024
	hy2InitConnWindow   = 8 * 1024 * 1024
	hy2MaxConnWindow    = 32 * 1024 * 1024
	hy2PipeBufferBytes  = 128 * 1024 // Local bridge; QUIC manages the WAN receive window.
)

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
	TunePacketConnBuffers(pconn)
	inbound := &hy2Inbound{streams: d.TCPDriver, localAddr: pconn.LocalAddr(), pending: make(map[string]hy2Pending)}
	d.addr = pconn.LocalAddr().String()
	d.server, err = hyserver.NewServer(&hyserver.Config{
		TLSConfig: hyserver.TLSConfig{Certificates: cert.Certificates},
		QUICConfig: hyserver.QUICConfig{
			InitialStreamReceiveWindow:     hy2InitStreamWindow,
			MaxStreamReceiveWindow:         hy2MaxStreamWindow,
			InitialConnectionReceiveWindow: hy2InitConnWindow,
			MaxConnectionReceiveWindow:     hy2MaxConnWindow,
			MaxIncomingStreams:             8,
		},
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
	TunePacketConnBuffers(udp)
	stop := context.AfterFunc(ctx, func() { _ = udp.Close() })
	defer stop()
	client, _, err := hyclient.NewClient(&hyclient.Config{
		ServerAddr:  udp.RemoteAddr(),
		ConnFactory: connectedPacketConn{udp},
		Auth:        peerCarrierAuth,
		QUICConfig: hyclient.QUICConfig{
			InitialStreamReceiveWindow:     hy2InitStreamWindow,
			MaxStreamReceiveWindow:         hy2MaxStreamWindow,
			InitialConnectionReceiveWindow: hy2InitConnWindow,
			MaxConnectionReceiveWindow:     hy2MaxConnWindow,
		},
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
	var ekm [32]byte
	var hasEKM bool
	if st, ok := client.(interface{ TLSConnectionState() tls.ConnectionState }); ok {
		ekm, hasEKM = exportChannelBinding(st.TLSConnectionState())
	}
	return &carrierStream{Conn: stream, closeSession: client.Close, ekm: ekm, hasEKM: hasEKM}, nil
}

// Use the underlay's destination-bound UDP socket. The upstream QUIC stack
// gets the PacketConn interface without opening an unmanaged socket.
type connectedPacketConn struct{ net.Conn }

func (p connectedPacketConn) New(net.Addr) (net.PacketConn, error) {
	if udp, ok := p.Conn.(*net.UDPConn); ok && (runtime.GOOS == "linux" || runtime.GOOS == "windows") {
		if remote, ok := udp.RemoteAddr().(*net.UDPAddr); ok {
			return connectedQUICSocket{UDPConn: udp, peer: normalizeUDPAddress(remote)}, nil
		}
	}
	return p, nil
}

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

// Expose the existing UDP socket for QUIC's path MTU discovery and Linux
// recvmmsg, ECN and GSO. Writes still go to the kernel-connected peer.
type connectedQUICSocket struct {
	*net.UDPConn
	peer netip.AddrPort
}

func normalizeUDPAddress(addr *net.UDPAddr) netip.AddrPort {
	ap := addr.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

func (p connectedQUICSocket) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := p.Read(b)
	return n, p.RemoteAddr(), err
}

func (p connectedQUICSocket) WriteTo(b []byte, addr net.Addr) (int, error) {
	if udpAddr, ok := addr.(*net.UDPAddr); !ok || udpAddr == nil || normalizeUDPAddress(udpAddr) != p.peer {
		return 0, errors.New("HY2 datagram destination changed")
	}
	return p.Write(b)
}

func (p connectedQUICSocket) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	if addr != nil && normalizeUDPAddress(addr) != p.peer {
		return 0, 0, errors.New("HY2 datagram destination changed")
	}
	return p.UDPConn.WriteMsgUDP(b, oob, nil)
}

// Hysteria reports the actual remote address in TCPRequest, immediately
// before calling Outbound.TCP. Give accepted requests a server-generated
// key so concurrent streams cannot associate with another peer's address.
type hy2Pending struct {
	addr   string
	local  net.Addr
	remote net.Addr
	ekm    [32]byte
	hasEKM bool
}

type hy2Inbound struct {
	streams   *TCPDriver
	localAddr net.Addr
	next      atomic.Uint64
	mu        sync.Mutex
	pending   map[string]hy2Pending
}

func (h *hy2Inbound) Authenticate(_ net.Addr, auth string, _ uint64) (bool, string) {
	return auth == peerCarrierAuth, peerCarrierAuth
}

func (h *hy2Inbound) TCPRequest(addr net.Addr, _, key string) {
	h.mu.Lock()
	ent := h.pending[key]
	ent.addr = addr.String()
	ent.local = h.localAddr
	ent.remote = addr
	h.pending[key] = ent
	h.mu.Unlock()
}

func (p connectedPacketConn) SetReadBuffer(bytes int) error {
	if rb, ok := p.Conn.(interface{ SetReadBuffer(int) error }); ok {
		return rb.SetReadBuffer(bytes)
	}
	return nil
}

func (p connectedPacketConn) SetWriteBuffer(bytes int) error {
	if wb, ok := p.Conn.(interface{ SetWriteBuffer(int) error }); ok {
		return wb.SetWriteBuffer(bytes)
	}
	return nil
}

type hy2ServerStream struct {
	hyserver.HyStream
	local  net.Addr
	remote net.Addr
}

func (s *hy2ServerStream) LocalAddr() net.Addr  { return s.local }
func (s *hy2ServerStream) RemoteAddr() net.Addr { return s.remote }

// HijackTCP takes direct ownership of the Hysteria QUIC stream inside TCPDriver,
// eliminating the 128 KiB buffered pipe bridge and copyTwoWay goroutine.
func (h *hy2Inbound) HijackTCP(key string, stream hyserver.HyStream) (bool, error) {
	h.mu.Lock()
	ent, ok := h.pending[key]
	delete(h.pending, key)
	h.mu.Unlock()
	if !ok || ent.addr == "" {
		return true, errors.New("unrecognized HY2 peer stream")
	}
	var conn net.Conn = &hy2ServerStream{
		HyStream: stream,
		local:    ent.local,
		remote:   ent.remote,
	}
	if ent.hasEKM {
		conn = &boundStreamConn{Conn: conn, ekm: ent.ekm, hasEKM: true}
	}
	if !h.streams.acceptConn(ent.addr, conn) {
		return true, errors.New("HY2 connection pool unavailable")
	}
	return true, nil
}

func (h *hy2Inbound) TCP(key string) (net.Conn, error) {
	h.mu.Lock()
	ent, ok := h.pending[key]
	delete(h.pending, key)
	h.mu.Unlock()
	if !ok || ent.addr == "" {
		return nil, errors.New("unrecognized HY2 peer stream")
	}
	var outbound net.Conn
	if !h.streams.acceptConnWith(ent.addr, func() net.Conn {
		var inbound net.Conn
		inbound, outbound = newBufferedConnPair(hy2PipeBufferBytes)
		if ent.hasEKM {
			return &boundStreamConn{Conn: inbound, ekm: ent.ekm, hasEKM: true}
		}
		return inbound
	}) {
		return nil, errors.New("HY2 connection pool unavailable")
	}
	return outbound, nil
}

// RequestHook and Outbound both define a TCP method with different
// signatures, so the request hook is exposed through a separate view.
type hy2RequestHook struct{ inbound *hy2Inbound }

func (hy2RequestHook) Check(isUDP bool, _ string) bool { return !isUDP }

func (h hy2RequestHook) TCP(stream hyserver.HyStream, target *string) ([]byte, error) {
	if *target != peerCarrierService {
		return nil, errors.New("unsupported HY2 destination")
	}
	key := strconv.FormatUint(h.inbound.next.Add(1), 10)
	if st, ok := stream.(interface{ TLSConnectionState() tls.ConnectionState }); ok {
		if ekm, ok := exportChannelBinding(st.TLSConnectionState()); ok {
			h.inbound.mu.Lock()
			h.inbound.pending[key] = hy2Pending{ekm: ekm, hasEKM: true}
			h.inbound.mu.Unlock()
		}
	}
	*target = key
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
