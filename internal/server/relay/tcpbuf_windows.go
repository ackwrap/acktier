//go:build windows

package relay

import (
	"net"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	winRelayTCPBufMin      = 2 << 20
	winRelayTCPBufMax      = 8 << 20
	winRelayTCPBufLimit    = 128 << 20
	winRelayCheckInterval  = 250 * time.Millisecond
	winRelayCheckMinBytes  = 512 << 10
	sioIdealSendBacklogQry = 0x4004747b
)

type relayTCPBufBudget struct {
	used atomic.Int64
}

func (b *relayTCPBufBudget) reserve(delta int64) bool {
	if delta <= 0 {
		return true
	}
	for used := b.used.Load(); used+delta <= winRelayTCPBufLimit; used = b.used.Load() {
		if b.used.CompareAndSwap(used, used+delta) {
			return true
		}
	}
	return false
}

// relayTCPBuffer dynamically scales SO_SNDBUF on authenticated Windows /relay
// streams while leaving SO_RCVBUF untouched for Windows TCP Receive Window
// Auto-Tuning.
type relayTCPBuffer struct {
	conn     *net.TCPConn
	budget   *relayTCPBufBudget
	mu       sync.Mutex
	next     time.Time
	txBytes  int64
	reserved int64
	closed   bool
}

func unwrapRelayTCPConn(conn net.Conn) *net.TCPConn {
	for conn != nil {
		if tc, ok := conn.(*net.TCPConn); ok {
			return tc
		}
		unwrapper, ok := conn.(interface{ NetConn() net.Conn })
		if !ok {
			return nil
		}
		next := unwrapper.NetConn()
		if next == conn {
			return nil
		}
		conn = next
	}
	return nil
}

func (b *relayTCPBuffer) init(conn net.Conn, budget *relayTCPBufBudget) {
	if tc := unwrapRelayTCPConn(conn); tc != nil {
		b.conn = tc
		b.budget = budget
	}
}

func (b *relayTCPBuffer) sampleTx(now time.Time, sentBytes int) {
	if b.conn == nil || sentBytes <= 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.reserved >= winRelayTCPBufMax {
		return
	}
	b.txBytes += int64(sentBytes)
	if now.Before(b.next) {
		return
	}
	first := b.next.IsZero()
	b.next = now.Add(winRelayCheckInterval)
	if first {
		b.txBytes = 0
		return
	}
	sent := b.txBytes
	b.txBytes = 0
	if sent < winRelayCheckMinBytes {
		return
	}
	raw, err := b.conn.SyscallConn()
	if err != nil {
		return
	}
	var current int
	var ideal uint32
	if err := raw.Control(func(fd uintptr) {
		handle := windows.Handle(fd)
		current, _ = windows.GetsockoptInt(handle, windows.SOL_SOCKET, windows.SO_SNDBUF)
		var outBytes uint32
		_ = windows.WSAIoctl(
			handle,
			sioIdealSendBacklogQry,
			nil,
			0,
			(*byte)(unsafe.Pointer(&ideal)),
			uint32(unsafe.Sizeof(ideal)),
			&outBytes,
			nil,
			0,
		)
	}); err != nil {
		return
	}
	target := max(int64(winRelayTCPBufMin), int64(ideal))
	if sent >= winRelayCheckMinBytes*4 || b.reserved >= winRelayTCPBufMin {
		target = winRelayTCPBufMax
	}
	if target > winRelayTCPBufMax {
		target = winRelayTCPBufMax
	}
	if target <= int64(current) || target <= b.reserved {
		return
	}
	delta := target - b.reserved
	if !b.budget.reserve(delta) {
		return
	}
	if err := b.conn.SetWriteBuffer(int(target)); err != nil {
		b.budget.used.Add(-delta)
		return
	}
	b.reserved = target
}

func (*relayTCPBuffer) sampleRx(time.Time, int) {}

func (b *relayTCPBuffer) release() {
	if b.conn == nil {
		return
	}
	b.mu.Lock()
	b.closed = true
	if b.reserved != 0 {
		b.budget.used.Add(-b.reserved)
		b.reserved = 0
	}
	b.mu.Unlock()
}
