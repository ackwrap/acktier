//go:build linux

package transport

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/ackwrap/acktier/pkg/types"
	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

const udpTXBatchSize = 32
const udpRXBatchSize = 16

type nativeUDPBatch struct {
	conn            *ipv4.PacketConn
	sendUnsupported atomic.Bool
}

func newNativeUDPBatch(conn net.PacketConn) *nativeUDPBatch {
	udp, ok := conn.(*net.UDPConn)
	if !ok {
		return nil
	}
	// The x/net message methods send sockaddr values for both IP families
	// through the original socket, including on a dual-stack listener.
	return &nativeUDPBatch{conn: ipv4.NewPacketConn(udp)}
}

type udpBatchMessages struct {
	messages [udpTXBatchSize]ipv4.Message
	buffers  [udpTXBatchSize][1][]byte
}

var udpTXMessages = sync.Pool{New: func() any {
	batch := new(udpBatchMessages)
	for i := range batch.messages {
		batch.messages[i].Buffers = batch.buffers[i][:]
	}
	return batch
}}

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
		for i := range min(len(packets), udpTXBatchSize) {
			batch.buffers[i][0] = nil
			batch.messages[i].Addr = nil
		}
		udpTXMessages.Put(batch)
	}()
	for sent := 0; sent < len(packets); {
		if err := ctx.Err(); err != nil {
			return sent, err
		}
		size := min(len(packets)-sent, udpTXBatchSize)
		for i := range size {
			batch.buffers[i][0] = packets[sent+i]
			batch.messages[i].Addr = destination
		}
		n, err := d.batch.conn.WriteBatch(batch.messages[:size], 0)
		sent += max(n, 0)
		if err != nil {
			return sent, err
		}
		if n == 0 {
			return sent, io.ErrShortWrite
		}
	}
	return len(packets), nil
}

// readNativeBatch returns false only when the socket has to use ReadFrom.
func (d *UDPDriver) readNativeBatch() bool {
	if d.batch == nil || d.onRecv == nil {
		return false
	}
	cache := make(map[netip.AddrPort]string, 64)
	var messages [udpRXBatchSize]ipv4.Message
	var buffers [udpRXBatchSize][1][]byte
	for i := range messages {
		buffers[i][0] = make([]byte, 65535)
		messages[i].Buffers = buffers[i][:]
	}
	for {
		n, err := d.batch.conn.ReadBatch(messages[:], 0)
		if err != nil {
			return !udpBatchUnsupported(err)
		}
		for _, msg := range messages[:n] {
			addr, ok := msg.Addr.(*net.UDPAddr)
			if !ok || msg.N == 0 || msg.Flags&unix.MSG_TRUNC != 0 {
				continue
			}
			d.onRecv(msg.Buffers[0][:msg.N:msg.N], types.Endpoint{
				Proto: types.ProtoUDP,
				Addr:  udpEndpointString(cache, addr.AddrPort()),
			})
		}
	}
}

func udpBatchUnsupported(err error) bool {
	return errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EPERM)
}
