package transport

import (
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

func TestNativeSocketCongestionControl(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	controller := func(c *net.TCPConn) string {
		t.Helper()
		raw, err := c.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var s string
		var optErr error
		if err = raw.Control(func(fd uintptr) { s, optErr = unix.GetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION) }); err != nil || optErr != nil {
			t.Fatalf("read congestion controller: %v %v", err, optErr)
		}
		return s
	}
	defaultController := controller(client)
	var budget tcpWriteBufferBudget
	var wrapped, plain tcpWriteBuffer
	wrapped.init(&carrierStream{socket: client}, &budget)
	plain.init(server, &budget)
	// Check support independently on the listener after testing the sockets.
	raw, err := ln.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var setErr error
	if err := raw.Control(func(fd uintptr) {
		setErr = unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, "bbr")
	}); err != nil {
		t.Fatal(err)
	}
	want := "bbr"
	if setErr != nil {
		want = defaultController
	}
	for _, sock := range []*net.TCPConn{client, server} {
		if got := controller(sock); got != want {
			t.Fatalf("controller=%s want=%s", got, want)
		}
	}
	t.Logf("default=%s selected=%s BBR probe=%v", defaultController, want, setErr)
}
