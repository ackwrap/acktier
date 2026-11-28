//go:build linux || windows

package transport

import (
	"net"
	"testing"
	"time"
)

func TestHY2ConnectedQUICSocket(t *testing.T) {
	for _, loopback := range []string{"127.0.0.1", "::1"} {
		t.Run(loopback, func(t *testing.T) {
			server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(loopback)})
			if err != nil {
				if loopback == "::1" {
					t.Skipf("IPv6 listener unavailable: %v", err)
				}
				t.Fatal(err)
			}
			defer server.Close()

			peer := server.LocalAddr().(*net.UDPAddr)
			udp, err := net.DialUDP("udp", nil, peer)
			if err != nil {
				t.Fatal(err)
			}
			defer udp.Close()

			packetConn, err := (connectedPacketConn{udp}).New(peer)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := packetConn.(connectedQUICSocket); !ok {
				t.Fatalf("HY2 PacketConn is %T, want native connected socket", packetConn)
			}
			deadline := time.Now().Add(5 * time.Second)
			if err := server.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			if err := packetConn.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}

			other := *peer
			other.Port = 0
			for _, addr := range []net.Addr{&other, (*net.UDPAddr)(nil)} {
				if n, err := packetConn.WriteTo([]byte("wrong peer"), addr); n != 0 || err == nil {
					t.Fatalf("unexpected write to %v: n=%d, err=%v", addr, n, err)
				}
			}
			if _, err := packetConn.WriteTo([]byte("request"), peer); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 64)
			n, source, err := server.ReadFromUDP(buf)
			if err != nil {
				t.Fatal(err)
			}
			if string(buf[:n]) != "request" || normalizeUDPAddress(source) != normalizeUDPAddress(udp.LocalAddr().(*net.UDPAddr)) {
				t.Fatalf("received %q from %v, want request from %v", buf[:n], source, udp.LocalAddr())
			}
			if _, err := server.WriteToUDP([]byte("reply"), source); err != nil {
				t.Fatal(err)
			}
			n, addr, err := packetConn.ReadFrom(buf)
			if err != nil {
				t.Fatal(err)
			}
			if string(buf[:n]) != "reply" || normalizeUDPAddress(addr.(*net.UDPAddr)) != normalizeUDPAddress(peer) {
				t.Fatalf("received %q from %v, want reply from %v", buf[:n], addr, peer)
			}
		})
	}
}
