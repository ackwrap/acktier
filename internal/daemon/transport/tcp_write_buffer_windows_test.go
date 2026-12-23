//go:build windows

package transport

import (
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsTCPWriteBufferAutotuneAndRelease(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	rawConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer rawConn.Close()
	srvConn := <-accepted
	defer srvConn.Close()

	tcpConn := rawConn.(*net.TCPConn)
	var budget tcpWriteBufferBudget
	var buf tcpWriteBuffer
	buf.init(tcpConn, &budget)

	t0 := time.Now()
	// First check initializes the sampling window.
	buf.sampleTx(t0, 64<<10)
	if budget.used.Load() != 0 {
		t.Fatalf("expected 0 reserved on first sample, got %d", budget.used.Load())
	}

	// Sustained high-throughput interval grows SO_SNDBUF and charges budget.
	buf.sampleTx(t0.Add(winTCPWriteCheckInterval), 4<<20)
	if got := budget.used.Load(); got != winTCPWriteBufferMax {
		t.Fatalf("expected %d budget reserved, got %d", winTCPWriteBufferMax, got)
	}

	raw, err := tcpConn.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	var sndBuf int
	if err := raw.Control(func(fd uintptr) {
		sndBuf, _ = windows.GetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_SNDBUF)
	}); err != nil {
		t.Fatalf("getsockopt SO_SNDBUF: %v", err)
	}
	if sndBuf < winTCPWriteBufferMin {
		t.Fatalf("expected SO_SNDBUF >= %d, got %d", winTCPWriteBufferMin, sndBuf)
	}

	buf.trimIdle(t0.Add(time.Second))
	if budget.used.Load() == 0 {
		t.Fatal("active socket lost its reservation")
	}
	buf.trimIdle(t0.Add(time.Minute))
	if budget.used.Load() != 0 {
		t.Fatal("idle socket kept its reservation")
	}
	buf.sampleTx(t0.Add(2*time.Minute), 4<<20)
	if budget.used.Load() == 0 {
		t.Fatal("socket could not grow again")
	}
	var mu sync.Mutex
	buf.release(&mu)
	if got := budget.used.Load(); got != 0 {
		t.Fatalf("expected 0 budget after release, got %d", got)
	}
}
