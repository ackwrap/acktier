//go:build windows

package transport

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	windowsUDPBatchSize = 32
	// Keep segments within a normal 1500-byte IPv6 MTU. Larger datagrams
	// retain the ordinary send path.
	windowsUDPSegmentSize = 1500 - 40 - 8
)

type nativeUDPBatch struct {
	conn        *net.UDPConn
	unsupported atomic.Bool
}

func newNativeUDPBatch(conn net.PacketConn) *nativeUDPBatch {
	udp, ok := conn.(*net.UDPConn)
	if !ok {
		return nil
	}
	raw, err := udp.SyscallConn()
	if err != nil {
		return nil
	}
	var optionErr error
	if err := raw.Control(func(fd uintptr) {
		_, optionErr = windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_UDP, windows.UDP_SEND_MSG_SIZE)
	}); err != nil || optionErr != nil {
		return nil
	}
	return &nativeUDPBatch{conn: udp}
}

// No receive coalescing is enabled on this socket; ReadFrom sees individual
// datagrams, including datagrams sent with segmentation.
func (d *UDPDriver) readNativeBatch() bool { return false }

type udpSegmentControl struct {
	header windows.WSACMSGHDR
	size   uint32
}

type udpSegmentBuffer struct {
	control udpSegmentControl
	payload [windowsUDPBatchSize * windowsUDPSegmentSize]byte
}

var udpSegmentBuffers = sync.Pool{New: func() any {
	return &udpSegmentBuffer{control: udpSegmentControl{header: windows.WSACMSGHDR{
		Len:   unsafe.Offsetof(udpSegmentControl{}.size) + unsafe.Sizeof(uint32(0)),
		Level: windows.IPPROTO_UDP,
		Type:  windows.UDP_SEND_MSG_SIZE,
	}}}
}}

func (b *udpSegmentBuffer) write(conn *net.UDPConn, dst netip.AddrPort, packets [][]byte) error {
	payload := b.payload[:0]
	for _, packet := range packets {
		payload = append(payload, packet...)
	}
	b.control.size = uint32(len(packets[0]))
	oob := unsafe.Slice((*byte)(unsafe.Pointer(&b.control)), int(unsafe.Sizeof(b.control)))
	// A successful message send is atomic; Go's Windows WSASendMsg wrapper
	// may report a zero byte count on synchronous success.
	_, _, err := conn.WriteMsgUDPAddrPort(payload, oob, dst)
	return err
}

func (d *UDPDriver) SendBatch(ctx context.Context, addr string, packets [][]byte) (int, error) {
	if d.batch == nil || d.batch.unsupported.Load() || len(packets) < 2 {
		return d.sendDatagrams(ctx, addr, packets)
	}
	dst, err := netip.ParseAddrPort(addr)
	if err != nil {
		return d.sendDatagrams(ctx, addr, packets)
	}
	dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())

	sent := 0
	var buffer *udpSegmentBuffer
	for sent < len(packets) {
		if err := ctx.Err(); err != nil {
			return sent, err
		}
		run := windowsUDPSegmentRun(packets[sent:])
		if run == 1 {
			if _, err := d.batch.conn.WriteToUDPAddrPort(packets[sent], dst); err != nil {
				return sent, err
			}
			sent++
			continue
		}
		if buffer == nil {
			buffer = udpSegmentBuffers.Get().(*udpSegmentBuffer)
			defer udpSegmentBuffers.Put(buffer)
		}
		err := buffer.write(d.batch.conn, dst, packets[sent:sent+run])
		switch {
		case err == nil:
			sent += run
			continue
		case errors.Is(err, windows.WSAEINVAL), errors.Is(err, windows.WSAENOPROTOOPT),
			errors.Is(err, windows.WSAEOPNOTSUPP), errors.Is(err, windows.ERROR_NOT_SUPPORTED):
			d.batch.unsupported.Store(true)
		case errors.Is(err, windows.WSAEMSGSIZE):
			// The path may have a smaller MTU. Try the remaining datagrams
			// separately without disabling segmentation on other paths.
		default:
			return sent, err
		}
		break
	}
	n, err := d.sendDatagrams(ctx, addr, packets[sent:])
	return sent + n, err
}

func windowsUDPSegmentRun(packets [][]byte) int {
	size := len(packets[0])
	if size == 0 || size > windowsUDPSegmentSize {
		return 1
	}
	limit := min(len(packets), windowsUDPBatchSize)
	for i := 1; i < limit; i++ {
		switch nextSize := len(packets[i]); {
		case nextSize == size:
			continue
		case nextSize > 0 && nextSize < size:
			// UDP segmentation preserves a final short datagram.
			return i + 1
		default:
			return i
		}
	}
	return limit
}
