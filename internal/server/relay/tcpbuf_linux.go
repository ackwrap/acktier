//go:build linux

package relay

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
	relayTCPBufTarget      = 16 << 20
	relayTCPBufServerLimit = 128 << 20
	relayTCPCheckInterval  = 250 * time.Millisecond
	relayTCPCheckMinBytes  = 512 << 10
)

type relayTCPBufBudget struct {
	used atomic.Int64
}

func (b *relayTCPBufBudget) reserve(bytes int64) bool {
	for used := b.used.Load(); used+bytes <= relayTCPBufServerLimit; used = b.used.Load() {
		if b.used.CompareAndSwap(used, used+bytes) {
			return true
		}
	}
	return false
}

// relayTCPBuffer safely scales SO_SNDBUF and SO_RCVBUF on authenticated high-BDP
// /relay TCP/TLS streams when kernel *_max exceeds tcp_*mem[2], bounded by a
// server-wide budget.
type relayTCPBuffer struct {
	conn       *net.TCPConn
	budget     *relayTCPBufBudget
	txMu       sync.Mutex
	txNext     time.Time
	txBytes    int64
	txReserved int64
	txStopped  bool
	txClosed   bool
	rxMu       sync.Mutex
	rxNext     time.Time
	rxBytes    int64
	rxReserved int64
	rxStopped  bool
	rxClosed   bool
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
	b.txMu.Lock()
	defer b.txMu.Unlock()
	if b.txClosed || b.txStopped || b.txReserved != 0 {
		return
	}
	b.txBytes += int64(sentBytes)
	if now.Before(b.txNext) {
		return
	}
	first := b.txNext.IsZero()
	b.txNext = now.Add(relayTCPCheckInterval)
	if first {
		b.txBytes = 0
		return
	}
	sent := b.txBytes
	b.txBytes = 0
	if sent < relayTCPCheckMinBytes || b.budget.used.Load() >= relayTCPBufServerLimit {
		return
	}
	target := b.linuxTarget(unix.SO_SNDBUF, "/proc/sys/net/core/wmem_max", "/proc/sys/net/ipv4/tcp_wmem")
	if target == 0 {
		b.txStopped = true
		return
	}
	if !b.budget.reserve(target) {
		return
	}
	if err := b.conn.SetWriteBuffer(int(target / 2)); err != nil {
		b.budget.used.Add(-target)
		return
	}
	b.txReserved = target
}

func (b *relayTCPBuffer) sampleRx(now time.Time, recvBytes int) {
	if b.conn == nil || recvBytes <= 0 {
		return
	}
	b.rxMu.Lock()
	defer b.rxMu.Unlock()
	if b.rxClosed || b.rxStopped || b.rxReserved != 0 {
		return
	}
	b.rxBytes += int64(recvBytes)
	if now.Before(b.rxNext) {
		return
	}
	first := b.rxNext.IsZero()
	b.rxNext = now.Add(relayTCPCheckInterval)
	if first {
		b.rxBytes = 0
		return
	}
	recv := b.rxBytes
	b.rxBytes = 0
	if recv < relayTCPCheckMinBytes || b.budget.used.Load() >= relayTCPBufServerLimit {
		return
	}
	target := b.linuxTarget(unix.SO_RCVBUF, "/proc/sys/net/core/rmem_max", "/proc/sys/net/ipv4/tcp_rmem")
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

func (b *relayTCPBuffer) linuxTarget(opt int, maxPath, autoPath string) int64 {
	raw, err := b.conn.SyscallConn()
	if err != nil {
		return 0
	}
	var current int
	if err := raw.Control(func(fd uintptr) {
		current, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, opt)
	}); err != nil || current <= 0 || current >= relayTCPBufTarget {
		return 0
	}
	userMax := readSysctlField(maxPath, 0)
	autoMax := readSysctlField(autoPath, 2)
	if userMax <= 0 || autoMax <= 0 {
		return 0
	}
	target := 2 * min(userMax, relayTCPBufTarget/2)
	if target <= max(int64(current), autoMax) {
		return 0
	}
	return target
}

func (b *relayTCPBuffer) release() {
	if b.conn == nil {
		return
	}
	b.txMu.Lock()
	b.txClosed = true
	if b.txReserved != 0 {
		b.budget.used.Add(-b.txReserved)
		b.txReserved = 0
	}
	b.txMu.Unlock()

	b.rxMu.Lock()
	b.rxClosed = true
	if b.rxReserved != 0 {
		b.budget.used.Add(-b.rxReserved)
		b.rxReserved = 0
	}
	b.rxMu.Unlock()
}

func readSysctlField(path string, idx int) int64 {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) <= idx {
		return 0
	}
	v, err := strconv.ParseInt(fields[idx], 10, 64)
	if err != nil {
		return 0
	}
	return v
}
