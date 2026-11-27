package underlay

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestWildcardListenersPreserveDualStack(t *testing.T) {
	capability, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback is unavailable: %v", err)
	}
	_ = capability.Close()
	paths := New("test-acktier")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	packet, err := paths.ListenPacket(ctx, "udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	_ = packet.SetDeadline(deadline)
	listener, err := paths.Listen(ctx, "tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_ = listener.(interface{ SetDeadline(time.Time) error }).SetDeadline(deadline)
	_, udpPort, _ := net.SplitHostPort(packet.LocalAddr().String())
	_, tcpPort, _ := net.SplitHostPort(listener.Addr().String())
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			var dial net.Dialer
			udp, err := dial.DialContext(ctx, "udp", net.JoinHostPort(host, udpPort))
			if err != nil {
				t.Fatal(err)
			}
			defer udp.Close()
			_ = udp.SetDeadline(deadline)
			if _, err := udp.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			var buf [4]byte
			n, peer, err := packet.ReadFrom(buf[:])
			if err != nil || n != 4 || string(buf[:]) != "ping" {
				t.Fatalf("wildcard UDP receive: %q, %v", buf, err)
			}
			if _, err := packet.WriteTo([]byte("pong"), peer); err != nil {
				t.Fatal(err)
			}
			if n, err := io.ReadFull(udp, buf[:]); err != nil || n != 4 || string(buf[:]) != "pong" {
				t.Fatalf("wildcard UDP reply: %q, %v", buf, err)
			}
			tcp, err := dial.DialContext(ctx, "tcp", net.JoinHostPort(host, tcpPort))
			if err != nil {
				t.Fatal(err)
			}
			defer tcp.Close()
			accepted, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			_ = accepted.Close()
		})
	}
}
