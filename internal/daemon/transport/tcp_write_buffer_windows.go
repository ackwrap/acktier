//go:build windows

package transport

import (
	"net"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	winTCPWriteBufferMin     = 2 << 20  // First bump once bulk traffic is detected
	winTCPWriteBufferMax     = 8 << 20  // Max per-stream SO_SNDBUF on Windows
	winTCPWriteBufferBudget  = 64 << 20 // Node-wide cap across all TCP/AnyTLS streams
	winTCPWriteCheckInterval = 250 * time.Millisecond
	winTCPWriteCheckMinBytes = 512 << 10 // 2 MB/s sustained TX triggers growth
	winTCPReuseBulkRate      = 8 << 20   // 8 MB/s marks stream as bulk
	winTCPReuseBulkHold      = time.Second
	sioIdealSendBacklogQuery = 0x4004747b // Windows Winsock SIO_IDEAL_SEND_BACKLOG_QUERY
)

type tcpWriteBufferBudget struct {
	used atomic.Int64
}

func (b *tcpWriteBufferBudget) reserve(delta int64) bool {
	if delta <= 0 {
		return true
	}
	for used := b.used.Load(); used+delta <= winTCPWriteBufferBudget; used = b.used.Load() {
		if b.used.CompareAndSwap(used, used+delta) {
			return true
		}
	}
	return false
}

// tcpWriteBuffer dynamically scales SO_SNDBUF on active Windows TCP/AnyTLS
// streams up to 8 MiB using SIO_IDEAL_SEND_BACKLOG_QUERY and sustained TX rate,
// while leaving SO_RCVBUF untouched so Windows TCP Receive Window Auto-Tuning
// remains active. Mutable TX fields are protected by tcpPeerConn.writeMu.
type tcpWriteBuffer struct {
	conn      *net.TCPConn
	budget    *tcpWriteBufferBudget
	nextCheck time.Time
	lastCheck time.Time
	txBytes   int64
	bulkUntil atomic.Int64
	reserved  int64
	original  int
	lastBulk  time.Time
	closed    bool
}

func (b *tcpWriteBuffer) init(conn net.Conn, budget *tcpWriteBufferBudget) {
	if tcpConn, ok := conn.(*net.TCPConn); ok {
		b.conn = tcpConn
		b.budget = budget
		return
	}
	if wrapped, ok := conn.(interface{ underlyingTCPConn() *net.TCPConn }); ok {
		if tcpConn := wrapped.underlyingTCPConn(); tcpConn != nil {
			b.conn = tcpConn
			b.budget = budget
		}
	}
}

func (b *tcpWriteBuffer) sample(time.Time) {}

func (b *tcpWriteBuffer) sampleTx(now time.Time, sentBytes int) {
	if b.conn == nil || b.closed || sentBytes <= 0 {
		return
	}
	b.txBytes += int64(sentBytes)
	if now.Before(b.nextCheck) {
		return
	}
	first := b.nextCheck.IsZero()
	b.nextCheck = now.Add(winTCPWriteCheckInterval)
	if first {
		b.lastCheck = now
		b.txBytes = 0
		return
	}
	sent := b.txBytes
	b.txBytes = 0
	interval := now.Sub(b.lastCheck)
	b.lastCheck = now
	if interval > 0 && interval <= winTCPReuseBulkHold && uint64(sent) >= uint64(interval)*winTCPReuseBulkRate/uint64(time.Second) {
		b.bulkUntil.Store(now.Add(winTCPReuseBulkHold).UnixNano())
	}
	if sent >= winTCPWriteCheckMinBytes {
		b.lastBulk = now
	}
	if sent < winTCPWriteCheckMinBytes || b.reserved >= winTCPWriteBufferMax {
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
			sioIdealSendBacklogQuery,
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
	if current <= 0 {
		return
	}
	target := windowsTCPWriteTarget(int64(current), int64(ideal), b.reserved, sent)
	if target <= b.reserved {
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
	if b.reserved == 0 {
		b.original = current
	}
	b.reserved = target
}

func windowsTCPWriteTarget(current, ideal, reserved, intervalSent int64) int64 {
	if current >= winTCPWriteBufferMax || reserved >= winTCPWriteBufferMax {
		return reserved
	}
	target := max(int64(winTCPWriteBufferMin), ideal*2, intervalSent*2)
	if intervalSent >= winTCPWriteCheckMinBytes*4 {
		// >= 8 MB/s sustained TX on a single stream: step straight to 8 MiB to saturate high-BDP WAN links.
		target = winTCPWriteBufferMax
	}
	if target > winTCPWriteBufferMax {
		target = winTCPWriteBufferMax
	}
	if target <= current || target <= reserved {
		return reserved
	}
	return target
}

// sampleRx is intentionally a no-op on Windows: calling setsockopt(SO_RCVBUF)
// disables Windows TCP Receive Window Auto-Tuning, which already scales RWND
// up to 16 MiB dynamically on high-BDP links.
func (*tcpWriteBuffer) sampleRx(time.Time, int) {}

func (b *tcpWriteBuffer) reuseStatus(now time.Time) (ready, bulk bool) {
	return true, now.UnixNano() < b.bulkUntil.Load()
}

func (*tcpWriteBuffer) stalled(time.Time) bool { return false }

func (b *tcpWriteBuffer) release(writeMu *sync.Mutex) {
	if b.conn == nil {
		return
	}
	writeMu.Lock()
	b.closed = true
	if b.reserved != 0 {
		b.budget.used.Add(-b.reserved)
		b.reserved = 0
	}
	writeMu.Unlock()
}

// Reuse the lane reaper. Do not hold the driver lock during socket operations.
func (d *TCPDriver) trimIdleWriteBuffers(now time.Time) {
	if d.writeBuffers.used.Load() == 0 {
		return
	}
	d.mu.RLock()
	peers := make([]*tcpPeerConn, 0, len(d.byID))
	for _, tc := range d.byID {
		peers = append(peers, tc)
	}
	d.mu.RUnlock()
	for _, tc := range peers {
		if tc.writeMu.TryLock() {
			tc.sendBuffer.trimIdle(now)
			tc.writeMu.Unlock()
		}
	}
}

func (b *tcpWriteBuffer) trimIdle(now time.Time) {
	if b.closed || b.reserved == 0 || now.Sub(b.lastBulk) < 30*time.Second {
		return
	}
	if err := b.conn.SetWriteBuffer(b.original); err == nil {
		b.budget.used.Add(-b.reserved)
		b.reserved = 0
	}
}
