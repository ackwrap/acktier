package transport

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"sync"

	"github.com/ackwrap/acktier/pkg/types"
)

const udpSocketBufferBytes = 8 * 1024 * 1024 // 8 MiB absorbs high-BDP bursts without OS UDP drops (auto-halves on OS limit)

const (
	udpMaxOffloadSegment = 1500 - 40 - 8 // Larger datagrams use ordinary sends.
	udpMaxOffloadPayload = 65535 - 40 - 8
)

// udpSegmentRun describes one UDP segmentation send. Only the last segment
// can be shorter; incompatible sizes and empty datagrams start a new send.
func udpSegmentRun(packets [][]byte) int {
	size := len(packets[0])
	if size == 0 || size > udpMaxOffloadSegment {
		return 1
	}
	limit := min(len(packets), udpMaxOffloadPayload/size)
	for i := 1; i < limit; i++ {
		switch nextSize := len(packets[i]); {
		case nextSize == size:
			continue
		case nextSize > 0 && nextSize < size:
			return i + 1
		default:
			return i
		}
	}
	return limit
}

// TunePacketConnBuffers enlarges kernel receive/send buffers on UDP-backed sockets when supported.
func TunePacketConnBuffers(conn any) {
	if rb, ok := conn.(interface{ SetReadBuffer(int) error }); ok {
		for sz := udpSocketBufferBytes; sz >= 512*1024; sz >>= 1 {
			if rb.SetReadBuffer(sz) == nil {
				break
			}
		}
	}
	if wb, ok := conn.(interface{ SetWriteBuffer(int) error }); ok {
		for sz := udpSocketBufferBytes; sz >= 512*1024; sz >>= 1 {
			if wb.SetWriteBuffer(sz) == nil {
				break
			}
		}
	}
}

// PacketHandler receives ownership of each wire packet from the transport.
type PacketHandler func(pkt []byte, src types.Endpoint)

// Driver abstracts an AckTier peer transport.
type Driver interface {
	Proto() types.TransportProto
	LocalAddr() string
	Send(ctx context.Context, addr string, pkt []byte) error
	Close() error
}

// UDPDriver transports wire frames as raw connectionless UDP datagrams.
type UDPDriver struct {
	conn    net.PacketConn
	onRecv  func(pkt []byte, src types.Endpoint) // consumes a borrowed datagram
	onBatch BatchPacketHandler
	closed  chan struct{}
	batch   *nativeUDPBatch

	addrMu    sync.RWMutex
	addrCache map[string]udpDestination
}

type udpDestination struct {
	addr *net.UDPAddr
	ap   netip.AddrPort
}

func NewUDPDriver(conn net.PacketConn, onRecv PacketHandler) *UDPDriver {
	if onRecv == nil {
		return newUDPDriver(conn, nil, nil)
	}
	return newUDPDriver(conn, func(pkt []byte, src types.Endpoint) {
		onRecv(bytes.Clone(pkt), src)
	}, nil)
}

// NewBorrowingUDPDriver uses the socket's receive buffers directly. The
// callbacks may modify datagrams but must not retain them after returning.
// A batch contains individual datagrams from one endpoint, in receive order.
func NewBorrowingUDPDriver(conn *net.UDPConn, onRecv PacketHandler, onBatch BatchPacketHandler) *UDPDriver {
	return newUDPDriver(conn, onRecv, onBatch)
}

func newUDPDriver(conn net.PacketConn, onRecv PacketHandler, onBatch BatchPacketHandler) *UDPDriver {
	TunePacketConnBuffers(conn)
	d := &UDPDriver{
		conn:      conn,
		onRecv:    onRecv,
		onBatch:   onBatch,
		closed:    make(chan struct{}),
		batch:     newNativeUDPBatch(conn),
		addrCache: make(map[string]udpDestination, 64),
	}
	go d.readLoop()
	return d
}

func (d *UDPDriver) Proto() types.TransportProto { return types.ProtoUDP }

func (d *UDPDriver) LocalAddr() string {
	if d.conn == nil || d.conn.LocalAddr() == nil {
		return ""
	}
	return d.conn.LocalAddr().String()
}

func (d *UDPDriver) resolveAddr(addr string) (udpDestination, error) {
	d.addrMu.RLock()
	dest, ok := d.addrCache[addr]
	d.addrMu.RUnlock()
	if ok {
		return dest, nil
	}
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		dest.ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		dest.addr = net.UDPAddrFromAddrPort(dest.ap)
	} else {
		uaddr, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return dest, err
		}
		dest.addr = uaddr
		ap := uaddr.AddrPort()
		dest.ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	d.addrMu.Lock()
	if len(d.addrCache) >= 2048 {
		clear(d.addrCache)
	}
	d.addrCache[addr] = dest
	d.addrMu.Unlock()
	return dest, nil
}

func (d *UDPDriver) Send(_ context.Context, addr string, pkt []byte) error {
	dest, err := d.resolveAddr(addr)
	if err != nil {
		return err
	}
	if conn, ok := d.conn.(*net.UDPConn); ok && dest.ap.IsValid() {
		_, err = conn.WriteToUDPAddrPort(pkt, dest.ap)
	} else {
		_, err = d.conn.WriteTo(pkt, dest.addr)
	}
	return err
}

func (d *UDPDriver) sendDatagrams(ctx context.Context, addr string, packets [][]byte) (int, error) {
	for i, packet := range packets {
		if err := ctx.Err(); err != nil {
			return i, err
		}
		if err := d.Send(ctx, addr, packet); err != nil {
			return i, err
		}
	}
	return len(packets), nil
}

func (d *UDPDriver) readLoop() {
	if d.readNativeBatch() {
		return
	}
	buf := make([]byte, 65535)
	if uconn, ok := d.conn.(*net.UDPConn); ok {
		epStrCache := make(map[netip.AddrPort]string, 64)
		for {
			n, ap, err := uconn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if d.onRecv == nil || n == 0 {
				continue
			}
			d.onRecv(buf[:n:n], types.Endpoint{
				Proto: types.ProtoUDP,
				Addr:  udpEndpointString(epStrCache, ap),
			})
		}
	}
	for {
		n, raddr, err := d.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		if d.onRecv == nil || n == 0 {
			continue
		}
		d.onRecv(buf[:n:n], types.Endpoint{
			Proto: types.ProtoUDP,
			Addr:  raddr.String(),
		})
	}
}

func udpEndpointString(cache map[netip.AddrPort]string, ap netip.AddrPort) string {
	normalized := netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	if addr, ok := cache[normalized]; ok {
		return addr
	}
	if len(cache) >= 2048 {
		clear(cache)
	}
	addr := normalized.String()
	cache[normalized] = addr
	return addr
}

func (d *UDPDriver) Close() error {
	select {
	case <-d.closed:
		return nil
	default:
		close(d.closed)
		if d.conn != nil {
			return d.conn.Close()
		}
		return nil
	}
}
