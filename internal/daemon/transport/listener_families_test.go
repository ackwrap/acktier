package transport

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

func TestWildcardListenerAdvertisementsMatchUDPDelivery(t *testing.T) {
	for _, network := range []string{"udp4", "udp6", "udp"} {
		t.Run(network, func(t *testing.T) {
			sock, err := net.ListenPacket(network, ":0")
			if err != nil {
				if network == "udp6" {
					t.Skipf("IPv6 socket unavailable: %v", err)
				}
				t.Fatal(err)
			}
			defer sock.Close()
			h := NewHub()
			h.Register(&UDPDriver{conn: sock})
			v4, v6 := h.ListenerFamilies(types.ProtoUDP)
			if network == "udp4" && (!v4 || v6) || network == "udp6" && (v4 || !v6) {
				t.Fatalf("%s reported v4=%t v6=%t", network, v4, v6)
			}
			for _, ip := range []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.IPv6Loopback()} {
				port := sock.LocalAddr().(*net.UDPAddr).AddrPort().Port()
				dst := net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, port))
				send, err := net.DialUDP("udp", nil, dst)
				var received bool
				if err == nil {
					defer send.Close()
					if _, err := send.Write([]byte{1}); err == nil {
						sock.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
						var b [1]byte
						_, _, err := sock.ReadFrom(b[:])
						received = err == nil
					}
				}
				advertised := h.LocalPortsOn(ip)[types.ProtoUDP] == port
				if advertised != received {
					t.Errorf("%s on %v: advertised=%t received=%t", ip, sock.LocalAddr(), advertised, received)
				}
			}
			t.Logf("%s: IPv4=%t IPv6=%t", sock.LocalAddr(), v4, v6)
		})
	}
}
