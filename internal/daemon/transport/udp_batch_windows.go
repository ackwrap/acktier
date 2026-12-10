//go:build windows

package transport

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/ackwrap/acktier/pkg/types"
	"golang.org/x/sys/windows"
)

const (
	windowsUDPBatchSize      = 48
	windowsUDPRecvMaxCoalesc = 65535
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

// readNativeBatch enables Windows UDP Receive Segment Coalescing (URO) when
// supported by the socket and delivers coalesced bursts in order.
// Returns false if URO is unavailable so readLoop falls back to ReadFrom.
func (d *UDPDriver) readNativeBatch() bool {
	if d.batch == nil || d.onRecv == nil {
		return false
	}
	if !setWindowsUDPURO(d.batch.conn, windowsUDPRecvMaxCoalesc) {
		return false
	}
	cache := make(map[netip.AddrPort]string, 64)
	buf := make([]byte, windowsUDPRecvMaxCoalesc)
	oob := make([]byte, 64)
	var batch [64][]byte
	for {
		n, oobn, flags, addr, err := d.batch.conn.ReadMsgUDPAddrPort(buf, oob)
		if err != nil {
			if errors.Is(err, windows.WSAEMSGSIZE) {
				// Oversized/truncated datagram; discard and keep reading.
				continue
			}
			return true
		}
		if n == 0 || flags&(windows.MSG_TRUNC|windows.MSG_CTRUNC) != 0 {
			continue
		}
		segSize, ok := parseWindowsUDPCoalescedSize(oob[:oobn])
		if !ok {
			continue
		}
		data := buf[:n]
		if segSize == 0 || segSize >= len(data) {
			ep := types.Endpoint{Proto: types.ProtoUDP, Addr: udpEndpointString(cache, addr)}
			if d.onBatch != nil {
				batch[0] = data[:len(data):len(data)]
				d.onBatch(batch[:1], ep, 0)
			} else {
				d.onRecv(data[:len(data):len(data)], ep)
			}
			continue
		}
		ep := types.Endpoint{Proto: types.ProtoUDP, Addr: udpEndpointString(cache, addr)}
		if d.onBatch != nil {
			count := 0
			for start := 0; start < len(data); start += segSize {
				end := min(start+segSize, len(data))
				batch[count] = data[start:end:end]
				count++
				if count == len(batch) {
					d.onBatch(batch[:count], ep, 0)
					count = 0
				}
			}
			if count > 0 {
				d.onBatch(batch[:count], ep, 0)
			}
			continue
		}
		for start := 0; start < len(data); start += segSize {
			end := min(start+segSize, len(data))
			d.onRecv(data[start:end:end], ep)
		}
	}
}

func setWindowsUDPURO(conn *net.UDPConn, maxCoalesced int) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var sockErr error
	err = raw.Control(func(fd uintptr) {
		sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_UDP, windows.UDP_RECV_MAX_COALESCED_SIZE, maxCoalesced)
	})
	return err == nil && sockErr == nil
}

// parseWindowsUDPCoalescedSize parses WSACMSGHDR entries for UDP_COALESCED_INFO.
// Returns (0, true) when no coalesced control message is present (ordinary single datagram).
func parseWindowsUDPCoalescedSize(oob []byte) (int, bool) {
	hdrSize := int(unsafe.Sizeof(windows.WSACMSGHDR{}))
	align := int(unsafe.Alignof(windows.WSACMSGHDR{}))
	for len(oob) >= hdrSize {
		hdr := (*windows.WSACMSGHDR)(unsafe.Pointer(&oob[0]))
		cmsgLen := int(hdr.Len)
		if cmsgLen < hdrSize || cmsgLen > len(oob) {
			return 0, false
		}
		if hdr.Level == windows.IPPROTO_UDP && hdr.Type == windows.UDP_COALESCED_INFO {
			data := oob[hdrSize:cmsgLen]
			if len(data) < 4 {
				return 0, false
			}
			sz := int(binary.LittleEndian.Uint32(data[:4]))
			if sz <= 0 || sz > windowsUDPRecvMaxCoalesc {
				return 0, false
			}
			return sz, true
		}
		step := (cmsgLen + align - 1) &^ (align - 1)
		if step <= 0 || step > len(oob) {
			break
		}
		oob = oob[step:]
	}
	return 0, true
}

type udpSegmentControl struct {
	header windows.WSACMSGHDR
	size   uint32
}

type udpSegmentBuffer struct {
	control udpSegmentControl
	payload [windowsUDPBatchSize * udpMaxOffloadSegment]byte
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
	destination, err := d.resolveAddr(addr)
	if err != nil {
		return 0, err
	}
	dst := destination.ap
	if !dst.IsValid() {
		return d.sendDatagrams(ctx, addr, packets)
	}

	sent := 0
	var buffer *udpSegmentBuffer
	for sent < len(packets) {
		if err := ctx.Err(); err != nil {
			return sent, err
		}
		end := sent + min(len(packets)-sent, windowsUDPBatchSize)
		run := udpSegmentRun(packets[sent:end])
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
