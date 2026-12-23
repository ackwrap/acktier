package acknet

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/tcpbuf"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

func newTCPTestStack(t *testing.T, ip netip.Addr) *UserspaceStack {
	t.Helper()
	s, err := newUserspaceStack(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	var v4, v6 netip.Prefix
	if ip.Is4() {
		v4 = netip.PrefixFrom(ip, 32)
	} else {
		v6 = netip.PrefixFrom(ip, 128)
	}
	if err := s.Configure(v4, v6, nil); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestUserspaceTCPNegotiatesWindowScaling(t *testing.T) {
	for _, pair := range [][2]string{{"192.0.2.1", "192.0.2.2"}, {"fd00::1", "fd00::2"}} {
		t.Run(pair[1], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			remote := netip.MustParseAddr(pair[1])
			dialer := newTCPTestStack(t, netip.MustParseAddr(pair[0]))
			server := newTCPTestStack(t, remote)
			ln, err := server.ListenTCP(0)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			port := uint16(ln.Addr().(*net.TCPAddr).Port)
			if other, err := server.ListenTCP(port); !errors.Is(err, ErrAddrInUse) {
				if other != nil {
					_ = other.Close()
				}
				t.Fatalf("duplicate listen: %v", err)
			}

			advertised := make(chan int, 2)
			go inspectTCPHandshake(dialer, server, advertised)
			go inspectTCPHandshake(server, dialer, advertised)
			conn, err := dialer.DialTCP(ctx, remote, port)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			for range 2 {
				select {
				case scale := <-advertised:
					if scale <= 0 {
						t.Fatalf("TCP handshake did not enable window scaling (scale=%d)", scale)
					}
				case <-ctx.Done():
					t.Fatal("TCP handshake not observed in both directions")
				}
			}
			deadline, _ := ctx.Deadline()
			_ = conn.SetWriteDeadline(deadline)
			want := bytes.Repeat([]byte("scaled TCP window"), 8192)
			if _, err := conn.Write(want); err != nil {
				t.Fatal(err)
			}
			// Close the listener if the final handshake does not reach it.
			stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
			defer stop()
			accepted, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer accepted.Close()
			if _, ok := accepted.(*ustackTCPConn); !ok {
				t.Fatalf("accepted %T without TCP buffer tuning", accepted)
			}
			_ = accepted.SetReadDeadline(deadline)
			got := make([]byte, len(want))
			if n, err := io.ReadFull(accepted, got); err != nil || !bytes.Equal(got, want) {
				tx, rx := dialer.tcpStack.Stats(), server.tcpStack.Stats()
				t.Fatalf("TCP payload: %d/%d bytes (%v), sent=%d received=%d retransmits=%d dropped=%d checksum errors=%d",
					n, len(want), err, tx.TCP.SegmentsSent.Value(), rx.TCP.ValidSegmentsReceived.Value(),
					tx.TCP.Retransmits.Value(), rx.DroppedPackets.Value(), rx.TCP.ChecksumErrors.Value())
			}
		})
	}
}

func TestUserspaceTCPBulkBufferBudget(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	remote := netip.MustParseAddr("192.0.2.2")
	dialer := newTCPTestStack(t, netip.MustParseAddr("192.0.2.1"))
	server := newTCPTestStack(t, remote)
	ln, err := server.ListenTCP(0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	advertised := make(chan int, 2)
	go inspectTCPHandshake(dialer, server, advertised)
	go inspectTCPHandshake(server, dialer, advertised)

	var firstTx, waiting *ustackTCPConn
	for i := range tcpbuf.MaxDirections + 1 {
		client, err := dialer.DialTCP(ctx, remote, port)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		accepted, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer accepted.Close()
		tx, rx := client.(*ustackTCPConn), accepted.(*ustackTCPConn)
		snd, rcv := tx.ep.SocketOptions(), rx.ep.SocketOptions()
		if snd.GetSendBufferSize() != tcp.DefaultSendBufferSize || rcv.GetReceiveBufferSize() != tcp.DefaultReceiveBufferSize {
			t.Fatal("an idle connection did not start with the default buffers")
		}
		// Simulate gVisor autotuning having reached the ordinary ceiling.
		snd.SetSendBufferSize(tcp.MaxBufferSize, false)
		if i == 0 {
			firstTx = tx
			rcv.SetReceiveBufferSize(tcp.MaxBufferSize, false)
			deadline, _ := ctx.Deadline()
			_ = tx.SetWriteDeadline(deadline)
			_ = rx.SetReadDeadline(deadline)
			data := make([]byte, tcpbuf.SampleBytes)
			if n, err := tx.Write(data); n != len(data) || err != nil {
				t.Fatalf("write %d/%d bytes: %v", n, len(data), err)
			}
			if _, err := io.ReadFull(rx, data); err != nil {
				t.Fatal(err)
			}
			if snd.GetSendBufferSize() != tcpbuf.BulkSize || rcv.GetReceiveBufferSize() != tcpbuf.BulkSize {
				t.Fatal("bulk transfer did not expand the write and read buffers")
			}
			if err := rx.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			_ = tx.SetReadDeadline(deadline)
			if n, err := tx.Read(data[:1]); n != 0 || err != io.EOF {
				t.Fatalf("read after peer half-close = (%d, %v), want EOF", n, err)
			}
		} else {
			want := i < tcpbuf.MaxDirections
			if got := dialer.tcpBuffers.Grow(tx.ep, tcpbuf.WriteDirection, dialer.closedCh); got != want {
				t.Fatalf("connection %d: grew=%v, want %v", i, got, want)
			}
			waiting = tx
		}
	}
	if waiting.ep.SocketOptions().GetSendBufferSize() != tcp.MaxBufferSize {
		t.Fatal("connection exceeded the node's buffer budget")
	}
	firstTx.ep.Abort()
	if !dialer.tcpBuffers.Grow(waiting.ep, tcpbuf.WriteDirection, dialer.closedCh) {
		t.Fatal("closed connection's budget was not reusable")
	}
}

func inspectTCPHandshake(from, to *UserspaceStack, scale chan<- int) {
	buf := make([]byte, from.MTU())
	reported := false
	for {
		n, err := from.ReadPacket(buf)
		if err != nil {
			return
		}
		// The virtual test link emits TCP with no IP extension headers.
		offset := header.IPv6MinimumSize
		if buf[0]>>4 == 4 {
			offset = header.IPv4MinimumSize
		}
		if !reported && n >= offset+header.TCPMinimumSize {
			tcp := header.TCP(buf[offset:n])
			if flags := tcp.Flags(); flags&header.TCPFlagSyn != 0 {
				scale <- header.ParseSynOptions(tcp.Options(), flags&header.TCPFlagAck != 0).WS
				reported = true
			}
		}
		_ = to.WritePacket(buf[:n])
	}
}
