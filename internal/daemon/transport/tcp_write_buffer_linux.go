package transport

import (
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const (
	tcpWriteBufferTarget    = 16 << 20
	tcpWriteBufferNodeLimit = 64 << 20
	tcpWriteNotsentLowat    = 128 << 10 // Cap unsent kernel backlog above cwnd while letting cwnd fill high-BDP pipes
	tcpWriteCheckInterval   = 250 * time.Millisecond
	tcpWriteCheckMinBytes   = 512 << 10
	tcpReuseLossHold        = 3 * time.Second
	tcpReuseSmallWindow     = 256 // MSS-sized segments
	tcpReuseBulkRate        = 8 << 20
	tcpReuseBulkHold        = time.Second
	tcpStallMinBacklog      = 128 << 10
	tcpStallMinDuration     = 500 * time.Millisecond
)

type tcpWriteBufferBudget struct {
	used atomic.Int64
}

func (b *tcpWriteBufferBudget) reserve(bytes int64) bool {
	for used := b.used.Load(); used+bytes <= tcpWriteBufferNodeLimit; used = b.used.Load() {
		if b.used.CompareAndSwap(used, used+bytes) {
			return true
		}
	}
	return false
}

// tcpWriteBuffer samples an active native TCP stream at most four times per
// second. Mutable fields are protected by tcpPeerConn.writeMu.
type tcpWriteBuffer struct {
	conn        *net.TCPConn
	budget      *tcpWriteBufferBudget
	nextCheck   time.Time
	lastCheck   time.Time
	lastAcked   uint64
	retrans     uint32
	lossUntil   atomic.Int64
	bulkUntil   atomic.Int64
	stallSince  time.Time
	stallUntil  atomic.Int64
	reserved    int64
	stopped     bool
	closed      bool
	rxMu        sync.Mutex
	rxNextCheck time.Time
	rxBytes     int64
	rxReserved  int64
	rxStopped   bool
	rxClosed    bool
}

func (b *tcpWriteBuffer) init(conn net.Conn, budget *tcpWriteBufferBudget) {
	b.conn, _ = conn.(*net.TCPConn)
	if wrapped, ok := conn.(interface{ underlyingTCPConn() *net.TCPConn }); ok {
		b.conn = wrapped.underlyingTCPConn()
	}
	if b.conn == nil {
		return
	}
	b.budget = budget
	// Per socket only. Kernels without BBR (or permission to use it) keep
	// their configured default congestion controller.
	if raw, err := b.conn.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) {
			_ = unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, "bbr")
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, tcpWriteNotsentLowat)
		})
	}
}

func (b *tcpWriteBuffer) sample(now time.Time) {
	if b.conn == nil || b.closed || now.Before(b.nextCheck) {
		return
	}
	first := b.nextCheck.IsZero()
	b.nextCheck = now.Add(tcpWriteCheckInterval)
	if first {
		return
	}
	raw, err := b.conn.SyscallConn()
	if err != nil {
		return
	}
	var info *unix.TCPInfo
	var current int
	canGrow := !b.stopped && b.reserved == 0
	if err := raw.Control(func(fd uintptr) {
		info, _ = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if canGrow {
			current, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF)
		}
	}); err != nil || info == nil {
		return
	}
	acked := b.observe(info, now)
	if !canGrow || current <= 0 {
		return
	}
	if current >= tcpWriteBufferTarget {
		b.stopped = true
		return
	}
	inFlight := uint64(info.Unacked)*uint64(info.Snd_mss) + uint64(info.Notsent_bytes)
	if acked < tcpWriteCheckMinBytes || inFlight < uint64(current)/2 {
		return
	}
	target := linuxTCPWriteTarget(int64(current))
	if target == 0 {
		b.stopped = true
		return
	}
	if !b.budget.reserve(target) {
		return
	}
	// Linux doubles a user SO_SNDBUF request for accounting. Only set it
	// when the resulting limit is higher than kernel TCP autotuning could use.
	if err := b.conn.SetWriteBuffer(int(target / 2)); err != nil {
		b.budget.used.Add(-target)
		return
	}
	b.reserved = target
}

func (b *tcpWriteBuffer) observe(info *unix.TCPInfo, now time.Time) uint64 {
	// Don't split a batch across a recovering stream and a healthy one:
	// they share the TUN writer, and extreme skew causes replay-window drops.
	// A few retransmits on a stream with a healthy window aren't a stall.
	acked := info.Bytes_acked - b.lastAcked
	interval := now.Sub(b.lastCheck)
	rateSample := interval > 0 && interval <= tcpReuseBulkHold
	bulk := rateSample && acked >= uint64(interval)*tcpReuseBulkRate/uint64(time.Second)
	smallWindow := info.Snd_cwnd < tcpReuseSmallWindow
	if smallWindow {
		b.bulkUntil.Store(0)
		if info.Total_retrans != b.retrans {
			b.lossUntil.Store(now.Add(tcpReuseLossHold).UnixNano())
		}
	} else if bulk {
		b.bulkUntil.Store(now.Add(tcpReuseBulkHold).UnixNano())
	}
	// A small window or a slow ACK rate alone is normal on idle streams.
	// Require recent loss and a persistently backlogged, slow sender.
	if smallWindow && now.UnixNano() < b.lossUntil.Load() && info.Notsent_bytes >= tcpStallMinBacklog && rateSample && !bulk {
		if b.stallSince.IsZero() {
			b.stallSince = now
		} else if now.Sub(b.stallSince) >= tcpStallMinDuration {
			b.stallUntil.Store(now.Add(tcpReuseBulkHold).UnixNano())
		}
	} else {
		b.stallSince = time.Time{}
		b.stallUntil.Store(0)
	}
	b.lastCheck = now
	b.lastAcked = info.Bytes_acked
	b.retrans = info.Total_retrans
	return acked
}

func (b *tcpWriteBuffer) stalled(now time.Time) bool {
	return now.UnixNano() < b.stallUntil.Load()
}

func (b *tcpWriteBuffer) reuseStatus(now time.Time) (ready, bulk bool) {
	nano := now.UnixNano()
	return nano >= b.lossUntil.Load(), nano < b.bulkUntil.Load()
}

func (*tcpWriteBuffer) sampleTx(time.Time, int) {}

// sampleRx mirrors sample() on the receive side for authenticated high-BDP
// TCP/AnyTLS streams: it only grows SO_RCVBUF when rmem_max exceeds tcp_rmem[2]
// and bulk receive traffic is observed, sharing the node-wide buffer budget.
func (b *tcpWriteBuffer) sampleRx(now time.Time, receivedBytes int) {
	if b.conn == nil || receivedBytes <= 0 {
		return
	}
	b.rxMu.Lock()
	defer b.rxMu.Unlock()
	if b.rxClosed || b.rxStopped || b.rxReserved != 0 {
		return
	}
	b.rxBytes += int64(receivedBytes)
	if now.Before(b.rxNextCheck) {
		return
	}
	first := b.rxNextCheck.IsZero()
	b.rxNextCheck = now.Add(tcpWriteCheckInterval)
	if first {
		b.rxBytes = 0
		return
	}
	rx := b.rxBytes
	b.rxBytes = 0
	if rx < tcpWriteCheckMinBytes {
		return
	}
	raw, err := b.conn.SyscallConn()
	if err != nil {
		return
	}
	var current int
	if err := raw.Control(func(fd uintptr) {
		current, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
	}); err != nil || current <= 0 {
		return
	}
	if current >= tcpWriteBufferTarget {
		b.rxStopped = true
		return
	}
	target := linuxTCPReadTarget(int64(current))
	if target == 0 {
		b.rxStopped = true
		return
	}
	if !b.budget.reserve(target) {
		return
	}
	if err := b.conn.SetReadBuffer(int(target / 2)); err != nil {
		b.budget.used.Add(-target)
		return
	}
	b.rxReserved = target
}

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

	b.rxMu.Lock()
	b.rxClosed = true
	if b.rxReserved != 0 {
		b.budget.used.Add(-b.rxReserved)
		b.rxReserved = 0
	}
	b.rxMu.Unlock()
}

func linuxTCPWriteTarget(current int64) int64 {
	userMax := readBufferLimit("/proc/sys/net/core/wmem_max", 0)
	autoMax := readBufferLimit("/proc/sys/net/ipv4/tcp_wmem", 2)
	return availableTCPWriteTarget(current, userMax, autoMax)
}

func linuxTCPReadTarget(current int64) int64 {
	userMax := readBufferLimit("/proc/sys/net/core/rmem_max", 0)
	autoMax := readBufferLimit("/proc/sys/net/ipv4/tcp_rmem", 2)
	return availableTCPWriteTarget(current, userMax, autoMax)
}

func availableTCPWriteTarget(current, userMax, autoMax int64) int64 {
	if userMax <= 0 || autoMax <= 0 {
		return 0
	}
	target := 2 * min(userMax, tcpWriteBufferTarget/2)
	if target <= max(current, autoMax) {
		return 0
	}
	return target
}

func readBufferLimit(path string, field int) int64 {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	values := strings.Fields(string(raw))
	if len(values) <= field {
		return 0
	}
	value, err := strconv.ParseInt(values[field], 10, 64)
	if err != nil {
		return 0
	}
	return value
}

func (*TCPDriver) trimIdleWriteBuffers(time.Time) {}
