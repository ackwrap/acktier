package acknet

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestSOCKS5LoopbackRestrictionAndRemoteAccessControl(t *testing.T) {
	srv := &Server{}

	// Wildcard and non-loopback bind addresses must be rejected by ListenSOCKS5.
	for _, bad := range []string{":0", "0.0.0.0:0", "[::]:0", "192.0.2.1:1080"} {
		if ln, err := srv.ListenSOCKS5(bad); err == nil {
			_ = ln.Close()
			t.Fatalf("ListenSOCKS5(%q) unexpectedly succeeded", bad)
		}
		// AllowRemote without explicit Authenticate/AllowClient must also be rejected.
		if ln, err := srv.ListenSOCKS5WithOptions(bad, SOCKS5Options{AllowRemote: true}); err == nil {
			_ = ln.Close()
			t.Fatalf("ListenSOCKS5WithOptions(%q, AllowRemote without auth) unexpectedly succeeded", bad)
		}
	}

	// ServeSOCKS5 must also reject an externally created wildcard listener.
	wildLn, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer wildLn.Close()
	if err := srv.ServeSOCKS5(wildLn); err == nil {
		t.Fatal("ServeSOCKS5 unexpectedly accepted wildcard listener")
	}

	// IPv4 loopback succeeds.
	ln4, err := srv.ListenSOCKS5("127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenSOCKS5(127.0.0.1:0) failed: %v", err)
	}
	defer ln4.Close()

	// IPv6 loopback succeeds when host supports IPv6 loopback.
	if probe6, err := net.Listen("tcp6", "[::1]:0"); err == nil {
		_ = probe6.Close()
		ln6, err := srv.ListenSOCKS5("[::1]:0")
		if err != nil {
			t.Fatalf("ListenSOCKS5([::1]:0) failed: %v", err)
		}
		defer ln6.Close()
	}

	// Wildcard succeeds ONLY when AllowRemote + explicit Authenticate are provided.
	lnRemote, err := srv.ListenSOCKS5WithOptions("0.0.0.0:0", SOCKS5Options{
		AllowRemote: true,
		Authenticate: func(user, pass string) bool {
			return user == "alice" && pass == "s3cr3t"
		},
	})
	if err != nil {
		t.Fatalf("ListenSOCKS5WithOptions(0.0.0.0:0 with auth) failed: %v", err)
	}
	defer lnRemote.Close()
}

func TestSOCKS5MethodNegotiationAndUserPassAuth(t *testing.T) {
	srv := &Server{}

	// 1. No-auth listener MUST reply 0x05 0xFF when client does not offer 0x00.
	lnNoAuth, err := srv.ListenSOCKS5("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnNoAuth.Close()

	c, err := net.DialTimeout("tcp", lnNoAuth.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	// Offer ONLY username/password (0x02), omitting no-auth (0x00).
	if _, err := c.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		t.Fatal(err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(c, resp[:]); err != nil {
		t.Fatal(err)
	}
	if resp != [2]byte{0x05, 0xFF} {
		t.Fatalf("no-auth server with only 0x02 offered replied %x, want 05ff", resp)
	}

	// 2. Authenticated listener MUST reject no-auth (0x00) with 0x05 0xFF, reject bad password with 0x01 0x01, and accept valid credentials with 0x01 0x00.
	lnAuth, err := srv.ListenSOCKS5WithOptions("127.0.0.1:0", SOCKS5Options{
		Authenticate: func(user, pass string) bool {
			return user == "alice" && pass == "s3cr3t"
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer lnAuth.Close()

	// 2a. Client offers only 0x00 -> 0x05 0xFF.
	c2, err := net.DialTimeout("tcp", lnAuth.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_ = c2.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = c2.Write([]byte{0x05, 0x01, 0x00})
	if _, err := io.ReadFull(c2, resp[:]); err != nil {
		t.Fatal(err)
	}
	if resp != [2]byte{0x05, 0xFF} {
		t.Fatalf("auth server with only 0x00 offered replied %x, want 05ff", resp)
	}

	// 2b. Client offers 0x02 with wrong password -> 0x05 0x02 then 0x01 0x01.
	c3, err := net.DialTimeout("tcp", lnAuth.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	_ = c3.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = c3.Write([]byte{0x05, 0x02, 0x00, 0x02})
	if _, err := io.ReadFull(c3, resp[:]); err != nil {
		t.Fatal(err)
	}
	if resp != [2]byte{0x05, 0x02} {
		t.Fatalf("auth server method selection = %x, want 0502", resp)
	}
	_, _ = c3.Write([]byte{0x01, 5, 'a', 'l', 'i', 'c', 'e', 5, 'w', 'r', 'o', 'n', 'g'})
	if _, err := io.ReadFull(c3, resp[:]); err != nil {
		t.Fatal(err)
	}
	if resp != [2]byte{0x01, 0x01} {
		t.Fatalf("wrong password reply = %x, want 0101", resp)
	}

	// 2c. Client offers 0x02 with valid credentials -> 0x05 0x02 then 0x01 0x00.
	c4, err := net.DialTimeout("tcp", lnAuth.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c4.Close()
	_ = c4.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = c4.Write([]byte{0x05, 0x01, 0x02})
	if _, err := io.ReadFull(c4, resp[:]); err != nil {
		t.Fatal(err)
	}
	if resp != [2]byte{0x05, 0x02} {
		t.Fatalf("auth server method selection = %x, want 0502", resp)
	}
	_, _ = c4.Write([]byte{0x01, 5, 'a', 'l', 'i', 'c', 'e', 6, 's', '3', 'c', 'r', '3', 't'})
	if _, err := io.ReadFull(c4, resp[:]); err != nil {
		t.Fatal(err)
	}
	if resp != [2]byte{0x01, 0x00} {
		t.Fatalf("valid password reply = %x, want 0100", resp)
	}
}
