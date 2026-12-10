//go:build linux

package transport

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/ackwrap/acktier/pkg/types"
	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

const (
	udpTXBatchSize = 64
	udpRXBatchSize = 32
	udpRXBurstSize = 128
)

type nativeUDPBatch struct {
	conn            *ipv4.PacketConn
	socket          *net.UDPConn
	sendGSO         atomic.Bool
	sendUnsupported atomic.Bool
}

func newNativeUDPBatch(conn net.PacketConn) *nativeUDPBatch {
	udp, ok := conn.(*net.UDPConn)
	if !ok {
		return nil
	}
	// The x/net message methods send sockaddr values for both IP families
	// through the original socket, including on a dual-stack listener.
	batch := &nativeUDPBatch{conn: ipv4.NewPacketConn(udp), socket: udp}
	if raw, err := udp.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) {
			_, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_SEGMENT)
			batch.sendGSO.Store(err == nil)
		})
	}
	return batch
}

type udpBatchMessages struct {
	messages [udpTXBatchSize]ipv4.Message
	ends     [udpTXBatchSize + 1]int
	controls [udpTXBatchSize][unix.SizeofCmsghdr + 8]byte
}

var udpTXMessages = sync.Pool{New: func() any { return new(udpBatchMessages) }}

func (d *UDPDriver) SendBatch(ctx context.Context, addr string, packets [][]byte) (int, error) {
	sent := 0
	if d.batch != nil && len(packets) > 1 && !d.batch.sendUnsupported.Load() {
		n, err := d.writeNativeBatch(ctx, addr, packets)
		sent = n
		if !udpBatchUnsupported(err) {
			return sent, err
		}
		d.batch.sendUnsupported.Store(true)
	}
	n, err := d.sendDatagrams(ctx, addr, packets[sent:])
	return sent + n, err
}

func (d *UDPDriver) writeNativeBatch(ctx context.Context, addr string, packets [][]byte) (int, error) {
	destination, err := d.resolveAddr(addr)
	if err != nil {
		return 0, err
	}
	batch := udpTXMessages.Get().(*udpBatchMessages)
	defer func() {
		clear(batch.messages[:min(len(packets), udpTXBatchSize)])
		udpTXMessages.Put(batch)
	}()
	gso := d.batch.sendGSO.Load()
	for sent := 0; sent < len(packets); {
		if err := ctx.Err(); err != nil {
			return sent, err
		}
		size := min(len(packets)-sent, udpTXBatchSize)
		messages := batch.prepare(destination.addr, packets[sent:sent+size], gso)
		n, err := d.batch.conn.WriteBatch(messages, 0)
		n = max(n, 0)
		sent += batch.ends[n]
		if err != nil {
			if n < len(messages) && len(messages[n].OOB) != 0 {
				unsupported := udpGSOUnsupported(err)
				if unsupported || errors.Is(err, unix.EMSGSIZE) {
					if unsupported {
						d.batch.sendGSO.Store(false)
					}
					// Keep already sent segments out of the retry. A
					// smaller path MTU only disables GSO for this write.
					gso = false
					continue
				}
			}
			return sent, err
		}
		if n == 0 {
			return sent, io.ErrShortWrite
		}
	}
	return len(packets), nil
}

func (b *udpBatchMessages) prepare(addr *net.UDPAddr, packets [][]byte, gso bool) []ipv4.Message {
	count := 0
	for start := 0; start < len(packets); {
		run := 1
		if gso {
			run = udpSegmentRun(packets[start:])
		}
		end := start + run
		msg := ipv4.Message{Addr: addr, Buffers: packets[start:end]}
		if run != 1 {
			msg.OOB = udpSegmentControl(b.controls[count][:], len(packets[start]))
		}
		b.messages[count] = msg
		count++
		b.ends[count] = end
		start = end
	}
	return b.messages[:count]
}

func udpSegmentControl(control []byte, size int) []byte {
	h := unix.Cmsghdr{Level: unix.IPPROTO_UDP, Type: unix.UDP_SEGMENT}
	h.SetLen(unix.CmsgLen(2))
	copy(control, unsafe.Slice((*byte)(unsafe.Pointer(&h)), unix.SizeofCmsghdr))
	binary.NativeEndian.PutUint16(control[unix.CmsgLen(0):], uint16(size))
	return control[:unix.CmsgSpace(2)]
}

func udpGSOUnsupported(err error) bool {
	return errors.Is(err, unix.EIO) || errors.Is(err, unix.EINVAL) ||
		errors.Is(err, unix.ENOPROTOOPT) || errors.Is(err, unix.EOPNOTSUPP)
}

// readNativeBatch returns false only when the socket has to use ReadFrom.
func (d *UDPDriver) readNativeBatch() bool {
	if d.batch == nil || d.onRecv == nil {
		return false
	}
	cache := make(map[netip.AddrPort]string, 64)
	var messages [udpRXBatchSize]ipv4.Message
	var buffers [udpRXBatchSize][1][]byte
	var controls [udpRXBatchSize][64]byte
	var burst udpReceiveBurst
	gro := setUDPGRO(d.batch.socket, 1)
	for i := range messages {
		buffers[i][0] = make([]byte, 65535)
		messages[i].Buffers = buffers[i][:]
		if gro {
			messages[i].OOB = controls[i][:]
		}
	}
	for {
		n, err := d.batch.conn.ReadBatch(messages[:], 0)
		if err != nil {
			if !udpBatchUnsupported(err) {
				return true
			}
			// ReadFrom cannot distinguish a GRO buffer from one datagram.
			// Keep reading control messages if we cannot restore the socket.
			if gro && !setUDPGRO(d.batch.socket, 0) {
				d.readUDPWithControl(cache, buffers[0][0], controls[0][:])
				return true
			}
			return false
		}
		for _, msg := range messages[:n] {
			addr, ok := msg.Addr.(*net.UDPAddr)
			if ok && msg.Flags&unix.MSG_TRUNC == 0 {
				d.deliverUDPMessage(cache, addr.AddrPort(), msg.Buffers[0][:msg.N], msg.OOB[:msg.NN], msg.Flags, gro, &burst)
			}
		}
		burst.deliver(d)
	}
}

func setUDPGRO(conn *net.UDPConn, enabled int) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var sockErr error
	err = raw.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, enabled)
	})
	return err == nil && sockErr == nil
}

func (d *UDPDriver) readUDPWithControl(cache map[netip.AddrPort]string, buf, control []byte) {
	var burst udpReceiveBurst
	for {
		n, controlLen, flags, addr, err := d.batch.socket.ReadMsgUDPAddrPort(buf, control)
		if err != nil {
			return
		}
		d.deliverUDPMessage(cache, addr, buf[:n], control[:controlLen], flags, true, &burst)
		burst.deliver(d)
	}
}

type udpReceiveBurst struct {
	ep      types.Endpoint
	packets [udpRXBurstSize][]byte
	count   int
}

func (b *udpReceiveBurst) deliver(d *UDPDriver) {
	switch b.count {
	case 0:
		return
	case 1:
		d.onRecv(b.packets[0], b.ep)
	default:
		d.onBatch(b.packets[:b.count], b.ep, 0)
	}
	b.count = 0
}

func (d *UDPDriver) deliverUDPMessage(cache map[netip.AddrPort]string, addr netip.AddrPort, data, control []byte, flags int, gro bool, burst *udpReceiveBurst) {
	if len(data) == 0 || flags&unix.MSG_TRUNC != 0 {
		return
	}
	size := len(data)
	if gro {
		if flags&unix.MSG_CTRUNC != 0 {
			return
		}
		if segment, ok := udpGROSize(control); !ok {
			return
		} else if segment != 0 {
			size = segment
		}
	}
	ep := types.Endpoint{Proto: types.ProtoUDP, Addr: udpEndpointString(cache, addr)}
	if d.onBatch != nil && burst.ep != ep {
		burst.deliver(d)
		burst.ep = ep
	}
	for start := 0; start < len(data); start += size {
		end := min(start+size, len(data))
		pkt := data[start:end:end]
		if d.onBatch == nil {
			d.onRecv(pkt, ep)
			continue
		}
		burst.packets[burst.count] = pkt
		burst.count++
		if burst.count == len(burst.packets) {
			burst.deliver(d)
		}
	}
}

func udpGROSize(control []byte) (int, bool) {
	for len(control) != 0 {
		header, data, rest, err := unix.ParseOneSocketControlMessage(control)
		if err != nil {
			return 0, false
		}
		if header.Level == unix.IPPROTO_UDP && header.Type == unix.UDP_GRO {
			switch len(data) {
			case 2:
				n := int(binary.NativeEndian.Uint16(data))
				return n, n > 0
			case 4:
				n := binary.NativeEndian.Uint32(data)
				return int(n), n > 0 && n <= 65535
			default:
				return 0, false
			}
		}
		control = rest
	}
	return 0, true
}

func udpBatchUnsupported(err error) bool {
	return errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EPERM)
}
