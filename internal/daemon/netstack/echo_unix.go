//go:build linux || darwin

package netstack

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"runtime"
	"syscall"

	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

func probeEcho(ctx context.Context, dst netip.Addr, payload []byte, paths *underlay.Network) bool {
	if ctx.Err() != nil {
		return false
	}
	network, bindAddr := "udp4", "0.0.0.0"
	proto := 1
	var request, reply icmp.Type = ipv4.ICMPTypeEcho, ipv4.ICMPTypeEchoReply
	if dst.Is6() {
		network, bindAddr = "udp6", "::"
		proto = 58
		request, reply = ipv6.ICMPTypeEchoRequest, ipv6.ICMPTypeEchoReply
	}
	var conn net.PacketConn
	var err error
	if paths != nil && paths.Active() && !dst.IsLoopback() {
		conn, err = listenProtectedEcho(dst, proto, paths)
	} else {
		conn, err = icmp.ListenPacket(network, bindAddr)
	}
	if err != nil {
		return false
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	var token [4]byte
	_, _ = rand.Read(token[:])
	echo := &icmp.Echo{ID: int(binary.BigEndian.Uint16(token[:2])), Seq: int(binary.BigEndian.Uint16(token[2:])), Data: payload}
	message := icmp.Message{Type: request, Body: echo}
	wire, err := message.Marshal(nil) // The kernel adds the ICMPv6 checksum.
	if err != nil {
		return false
	}
	if _, err := conn.WriteTo(wire, net.UDPAddrFromAddrPort(netip.AddrPortFrom(dst, 0))); err != nil {
		return false
	}
	for {
		n, from, err := conn.ReadFrom(wire)
		if err != nil {
			return false
		}
		source, ok := from.(*net.UDPAddr)
		if !ok || source.AddrPort().Addr().Unmap() != dst {
			continue
		}
		msg, err := icmp.ParseMessage(proto, wire[:n])
		if err != nil || msg.Type != reply || msg.Code != 0 {
			continue
		}
		// The datagram ICMP socket already demultiplexes the echo ID,
		// which can be rewritten by the kernel when sending the request.
		if body, ok := msg.Body.(*icmp.Echo); ok && body.Seq == echo.Seq && bytes.Equal(body.Data, payload) {
			return true
		}
	}
}

func listenProtectedEcho(dst netip.Addr, proto int, paths *underlay.Network) (net.PacketConn, error) {
	family, addr := unix.AF_INET, unix.Sockaddr(&unix.SockaddrInet4{})
	if dst.Is6() {
		family, addr = unix.AF_INET6, &unix.SockaddrInet6{}
	}
	syscall.ForkLock.RLock()
	fd, err := unix.Socket(family, unix.SOCK_DGRAM, proto)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "ICMP echo")
	defer file.Close()
	if runtime.GOOS == "darwin" && !dst.Is6() {
		// IP_STRIPHDR makes the ping socket return just the ICMP message.
		const ipStripHeader = 0x17
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, ipStripHeader, 1); err != nil {
			return nil, err
		}
	}
	if err := unix.Bind(fd, addr); err != nil {
		return nil, err
	}
	conn, err := net.FilePacketConn(file)
	if err != nil {
		return nil, err
	}
	raw, err := conn.(*net.UDPConn).SyscallConn()
	if err == nil {
		err = paths.ProtectOutbound(raw, dst)
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}
