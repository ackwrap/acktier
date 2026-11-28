package transport

import (
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestTCPWriteBufferRespectsKernelLimits(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		current, userMax, autoMax int64
		want                      int64
	}{
		{"default Linux sysctl limit", 2 << 20, 212992, 4 << 20, 0},
		{"do not replace larger autotuning cap", 4 << 20, 4 << 20, 16 << 20, 0},
		{"do not shrink current buffer", 10 << 20, 4 << 20, 4 << 20, 0},
		{"unknown kernel limit", 4 << 20, 4 << 20, 0, 0},
		{"use smaller system limit", 4 << 20, 4 << 20, 4 << 20, 8 << 20},
		{"cap growth on a high limit system", 8 << 20, 32 << 20, 4 << 20, 16 << 20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := availableTCPWriteTarget(tc.current, tc.userMax, tc.autoMax); got != tc.want {
				t.Fatalf("write-buffer target = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestTCPReusePausesOnlyDuringCongestionCollapse(t *testing.T) {
	var b tcpWriteBuffer
	now := time.Now()
	b.observe(&unix.TCPInfo{Total_retrans: 1, Snd_cwnd: 2048}, now.Add(-tcpWriteCheckInterval))
	b.observe(&unix.TCPInfo{Total_retrans: 2, Snd_cwnd: 2048, Bytes_acked: 3 << 20}, now)
	if ready, bulk := b.reuseStatus(now); !ready || !bulk {
		t.Fatal("bulk traffic with ordinary retransmissions did not qualify")
	}
	b.observe(&unix.TCPInfo{Total_retrans: 3, Snd_cwnd: 80, Bytes_acked: 3 << 20}, now)
	ready, bulk := b.reuseStatus(now)
	beforeEnd, _ := b.reuseStatus(now.Add(tcpReuseLossHold - time.Millisecond))
	afterEnd, _ := b.reuseStatus(now.Add(tcpReuseLossHold))
	if ready || bulk || beforeEnd || !afterEnd {
		t.Fatal("TCP path did not pause and recover after congestion collapse")
	}
}

func TestTCPWriteStallRequiresSustainedBacklog(t *testing.T) {
	var b tcpWriteBuffer
	now := time.Now()
	sample := unix.TCPInfo{Snd_cwnd: 2048}
	b.observe(&sample, now)
	sample.Total_retrans++
	sample.Snd_cwnd = 80
	for range 4 {
		now = now.Add(tcpWriteCheckInterval)
		b.observe(&sample, now)
	}
	if b.stalled(now) {
		t.Fatal("idle socket reported a write stall")
	}
	sample.Notsent_bytes = 2 << 20
	for range 2 {
		now = now.Add(tcpWriteCheckInterval)
		b.observe(&sample, now)
		if b.stalled(now) {
			t.Fatal("transient congestion reported a sustained stall")
		}
	}
	now = now.Add(tcpWriteCheckInterval)
	b.observe(&sample, now)
	if !b.stalled(now) {
		t.Fatal("sustained backlog with recent loss and slow ACKs was missed")
	}
	now = now.Add(tcpWriteCheckInterval)
	sample.Bytes_acked += 4 << 20
	b.observe(&sample, now)
	if b.stalled(now) {
		t.Fatal("ACKs let the send queue progress, but the stall stayed active")
	}
}

func TestTCPWriteBufferBudgetReclaimedByReset(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	d := NewTCPDriver(nil, nil, nil)
	defer d.Close()
	tc, err := d.dialPeer(t.Context(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	other, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()

	const otherStreams = tcpWriteBufferNodeLimit - tcpWriteBufferTarget
	tc.writeMu.Lock()
	ok := d.writeBuffers.reserve(otherStreams) && d.writeBuffers.reserve(tcpWriteBufferTarget)
	if ok {
		tc.sendBuffer.reserved = tcpWriteBufferTarget
	}
	tc.writeMu.Unlock()
	if !ok || d.writeBuffers.reserve(1) {
		t.Fatal("TCP send-buffer budget did not account for the socket")
	}
	d.ResetConnections()
	// The read loop may also close this connection after ResetConnections.
	// Closing it again must not release the same reservation twice.
	tc.close()
	if got := d.writeBuffers.used.Load(); got != otherStreams {
		t.Fatalf("TCP send-buffer budget after reset = %d, want %d", got, otherStreams)
	}
}
