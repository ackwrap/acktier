package relay

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
)

type probeReplyRecorder struct {
	net.PacketConn
	replies []protocol.NATProbeReply
}

func (c *probeReplyRecorder) WriteTo(pkt []byte, _ net.Addr) (int, error) {
	reply, _ := protocol.DecodeNATProbeReply(pkt)
	c.replies = append(c.replies, reply)
	return len(pkt), nil
}

func TestNATAlternateRequiresValidatedSource(t *testing.T) {
	primary, alternate := &probeReplyRecorder{}, &probeReplyRecorder{}
	sources := STUNAlternates{Port: alternate}
	key := newNATProbeKey()
	source := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:1234"))
	other := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:1235"))
	req := protocol.NATProbeRequest{Change: protocol.NATProbeChangePort}

	serveNATProbe(primary, sources, key, protocol.EncodeNATProbeRequest(req), source)
	if len(alternate.replies) != 0 || len(primary.replies) != 1 || primary.replies[0].AlternateSent {
		t.Fatal("unauthenticated request emitted an alternate reply")
	}
	req.Cookie = primary.replies[0].Cookie
	serveNATProbe(primary, sources, key, protocol.EncodeNATProbeRequest(req), other)
	if len(alternate.replies) != 0 || primary.replies[1].AlternateSent {
		t.Fatal("return-path cookie could be reused from a different port")
	}

	serveNATProbe(primary, sources, key, protocol.EncodeNATProbeRequest(req), source)
	if len(alternate.replies) != 1 || !alternate.replies[0].FromAlternate || !primary.replies[2].AlternateSent {
		t.Fatal("valid return-path cookie did not trigger the alternate probe")
	}
}

func listenLoopbackUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func startTestSTUNServer(t *testing.T, conn net.PacketConn, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	t.Cleanup(func() {
		_ = conn.Close()
		<-done
	})
}

func TestServeSTUNStandardBindingRequest(t *testing.T) {
	serverConn := listenLoopbackUDP(t)
	startTestSTUNServer(t, serverConn, func() {
		ServeSTUNWithAlternates(serverConn, STUNAlternates{})
	})

	clientConn := listenLoopbackUDP(t)
	clientAddr := clientConn.LocalAddr().(*net.UDPAddr).AddrPort()

	txID := protocol.STUNTransactionID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	req := protocol.EncodeSTUNBindingRequest(txID)
	if _, err := clientConn.WriteToUDP(req, serverConn.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatalf("WriteToUDP: %v", err)
	}

	buf := make([]byte, 512)
	_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, raddr, err := clientConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("ReadFromUDP: %v", err)
	}
	if raddr.AddrPort() != serverConn.LocalAddr().(*net.UDPAddr).AddrPort() {
		t.Fatalf("unexpected reply source %v, want %v", raddr, serverConn.LocalAddr())
	}

	gotTxID, mapped, ok := protocol.DecodeSTUNBindingResponse(buf[:n])
	if !ok {
		t.Fatal("DecodeSTUNBindingResponse failed")
	}
	if gotTxID != txID {
		t.Fatalf("txID mismatch: got %x want %x", gotTxID, txID)
	}
	if mapped != clientAddr {
		t.Fatalf("XOR-MAPPED-ADDRESS = %v, want %v", mapped, clientAddr)
	}
}

func TestServeSTUNCoexistsWithNativeNATProbe(t *testing.T) {
	primary := listenLoopbackUDP(t)
	altPort := listenLoopbackUDP(t)
	altAddr := listenLoopbackUDP(t)

	startTestSTUNServer(t, primary, func() {
		ServeSTUNWithAlternates(primary, STUNAlternates{Port: altPort, Address: altAddr})
	})

	client := listenLoopbackUDP(t)
	clientAddr := client.LocalAddr().(*net.UDPAddr).AddrPort()
	primaryAddr := primary.LocalAddr().(*net.UDPAddr)
	altPortAddr := altPort.LocalAddr().(*net.UDPAddr).AddrPort()
	altAddrAddr := altAddr.LocalAddr().(*net.UDPAddr).AddrPort()

	sendSTUNAndCheck := func(txID protocol.STUNTransactionID) {
		t.Helper()
		if _, err := client.WriteToUDP(protocol.EncodeSTUNBindingRequest(txID), primaryAddr); err != nil {
			t.Fatalf("WriteToUDP STUN: %v", err)
		}
		buf := make([]byte, 512)
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := client.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("ReadFromUDP STUN: %v", err)
		}
		gotTx, mapped, ok := protocol.DecodeSTUNBindingResponse(buf[:n])
		if !ok || gotTx != txID || mapped != clientAddr {
			t.Fatalf("STUN response mismatch: ok=%v tx=%x mapped=%v want=%v", ok, gotTx, mapped, clientAddr)
		}
	}

	// 1. Standard RFC 5389 STUN Binding Request succeeds.
	sendSTUNAndCheck(protocol.STUNTransactionID{0xaa, 0xbb, 0xcc, 1})

	// 2. Native NATProbeRequest obtains a return-path HMAC cookie.
	probeReq := protocol.NATProbeRequest{
		Token:  [16]byte{1, 1, 2, 3, 5, 8, 13, 21, 34, 55, 89, 144},
		Change: protocol.NATProbeChangePort,
	}
	if _, err := client.WriteToUDP(protocol.EncodeNATProbeRequest(probeReq), primaryAddr); err != nil {
		t.Fatalf("WriteToUDP NATProbe: %v", err)
	}
	buf := make([]byte, 512)
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := client.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("ReadFromUDP NATProbe: %v", err)
	}
	firstReply, ok := protocol.DecodeNATProbeReply(buf[:n])
	if !ok {
		t.Fatal("DecodeNATProbeReply failed")
	}
	if firstReply.Token != probeReq.Token || firstReply.Mapped != clientAddr || firstReply.AlternateSent {
		t.Fatalf("unexpected initial NATProbe reply: %+v", firstReply)
	}

	// 3. Interleaved standard STUN request continues working on the same listener.
	sendSTUNAndCheck(protocol.STUNTransactionID{0xdd, 0xee, 0xff, 2})

	// 4. Native ChangePort and ChangeAddress probes with valid cookie emit both
	// primary and alternate replies from the expected sockets.
	checkAlternate := func(change protocol.NATProbeChange, wantAltSource netip.AddrPort) {
		t.Helper()
		req := protocol.NATProbeRequest{
			Token:  [16]byte{9, 8, 7, 6, 5, 4, 3, 2, 1, byte(change), 0x11, 0x22},
			Cookie: firstReply.Cookie,
			Change: change,
		}
		if _, err := client.WriteToUDP(protocol.EncodeNATProbeRequest(req), primaryAddr); err != nil {
			t.Fatalf("WriteToUDP NATProbe change=%d: %v", change, err)
		}
		var sawPrimary, sawAlternate bool
		for i := 0; i < 2; i++ {
			_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, from, err := client.ReadFromUDP(buf)
			if err != nil {
				t.Fatalf("ReadFromUDP change=%d reply %d: %v", change, i, err)
			}
			reply, ok := protocol.DecodeNATProbeReply(buf[:n])
			if !ok {
				t.Fatalf("DecodeNATProbeReply change=%d reply %d failed", change, i)
			}
			if reply.Token != req.Token || reply.Mapped != clientAddr {
				t.Fatalf("change=%d reply mismatch: %+v", change, reply)
			}
			if reply.FromAlternate {
				if from.AddrPort() != wantAltSource {
					t.Fatalf("alternate reply source = %v, want %v", from.AddrPort(), wantAltSource)
				}
				sawAlternate = true
			} else {
				if from.AddrPort() != primaryAddr.AddrPort() || !reply.AlternateSent {
					t.Fatalf("primary reply unexpected: from=%v reply=%+v", from.AddrPort(), reply)
				}
				sawPrimary = true
			}
		}
		if !sawPrimary || !sawAlternate {
			t.Fatalf("change=%d missing reply: primary=%v alternate=%v", change, sawPrimary, sawAlternate)
		}
	}

	checkAlternate(protocol.NATProbeChangePort, altPortAddr)
	checkAlternate(protocol.NATProbeChangeAddress, altAddrAddr)
}

func TestServeSTUNWithLimiterThrottlesStandardAndNative(t *testing.T) {
	clock := newFakeClock()
	cfg := DefaultSTUNRateLimitConfig()
	cfg.PerIPRate = 1.0
	cfg.PerIPBurst = 4
	cfg.PerPrefixRate = 10.0
	cfg.PerPrefixBurst = 16
	cfg.GlobalRate = 100.0
	cfg.GlobalBurst = 64
	cfg.ExemptLoopback = false
	cfg.Now = clock.Now
	limiter := NewSTUNRateLimiter(cfg)

	serverConn := listenLoopbackUDP(t)
	startTestSTUNServer(t, serverConn, func() {
		ServeSTUNWithLimiter(serverConn, STUNAlternates{}, limiter)
	})

	client := listenLoopbackUDP(t)
	serverAddr := serverConn.LocalAddr().(*net.UDPAddr)
	clientAddr := client.LocalAddr().(*net.UDPAddr).AddrPort()
	buf := make([]byte, 512)

	// Consume the burst of 4: 2 standard STUN + 2 native NATProbe requests.
	for i := 0; i < 2; i++ {
		txID := protocol.STUNTransactionID{byte(i + 1)}
		if _, err := client.WriteToUDP(protocol.EncodeSTUNBindingRequest(txID), serverAddr); err != nil {
			t.Fatalf("WriteToUDP STUN %d: %v", i, err)
		}
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := client.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("ReadFromUDP STUN %d: %v", i, err)
		}
		gotTx, mapped, ok := protocol.DecodeSTUNBindingResponse(buf[:n])
		if !ok || gotTx != txID || mapped != clientAddr {
			t.Fatalf("STUN %d reply invalid", i)
		}
	}
	for i := 0; i < 2; i++ {
		req := protocol.NATProbeRequest{Token: [16]byte{0x42, byte(i + 1)}}
		if _, err := client.WriteToUDP(protocol.EncodeNATProbeRequest(req), serverAddr); err != nil {
			t.Fatalf("WriteToUDP NATProbe %d: %v", i, err)
		}
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := client.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("ReadFromUDP NATProbe %d: %v", i, err)
		}
		reply, ok := protocol.DecodeNATProbeReply(buf[:n])
		if !ok || reply.Token != req.Token || reply.Mapped != clientAddr {
			t.Fatalf("NATProbe %d reply invalid", i)
		}
	}
	if got := limiter.Dropped(); got != 0 {
		t.Fatalf("Dropped() after burst = %d, want 0", got)
	}

	// Send 3 excess standard STUN + 3 excess native NATProbe requests; all 6
	// must be throttled with no reply.
	for i := 0; i < 3; i++ {
		txID := protocol.STUNTransactionID{0xee, byte(i + 1)}
		if _, err := client.WriteToUDP(protocol.EncodeSTUNBindingRequest(txID), serverAddr); err != nil {
			t.Fatalf("WriteToUDP excess STUN %d: %v", i, err)
		}
		req := protocol.NATProbeRequest{Token: [16]byte{0xee, byte(i + 1)}}
		if _, err := client.WriteToUDP(protocol.EncodeNATProbeRequest(req), serverAddr); err != nil {
			t.Fatalf("WriteToUDP excess NATProbe %d: %v", i, err)
		}
	}

	deadline := time.Now().Add(2 * time.Second)
	for limiter.Dropped() < 6 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := limiter.Dropped(); got != 6 {
		t.Fatalf("Dropped() after excess traffic = %d, want 6", got)
	}

	_ = client.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if n, _, err := client.ReadFromUDP(buf); err == nil {
		t.Fatalf("unexpected reply (%d bytes) for throttled requests", n)
	} else {
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Fatalf("unexpected ReadFromUDP error: %v", err)
		}
	}

	// Advancing fake clock refills tokens so both standard STUN and native
	// NATProbe requests succeed again.
	clock.Advance(2 * time.Second)

	txID := protocol.STUNTransactionID{0x77}
	if _, err := client.WriteToUDP(protocol.EncodeSTUNBindingRequest(txID), serverAddr); err != nil {
		t.Fatalf("WriteToUDP post-refill STUN: %v", err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := client.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("ReadFromUDP post-refill STUN: %v", err)
	}
	if gotTx, mapped, ok := protocol.DecodeSTUNBindingResponse(buf[:n]); !ok || gotTx != txID || mapped != clientAddr {
		t.Fatalf("post-refill STUN reply invalid: ok=%v tx=%x mapped=%v", ok, gotTx, mapped)
	}

	req := protocol.NATProbeRequest{Token: [16]byte{0x88}}
	if _, err := client.WriteToUDP(protocol.EncodeNATProbeRequest(req), serverAddr); err != nil {
		t.Fatalf("WriteToUDP post-refill NATProbe: %v", err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err = client.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("ReadFromUDP post-refill NATProbe: %v", err)
	}
	if reply, ok := protocol.DecodeNATProbeReply(buf[:n]); !ok || reply.Token != req.Token || reply.Mapped != clientAddr {
		t.Fatalf("post-refill NATProbe reply invalid: ok=%v reply=%+v", ok, reply)
	}
}
