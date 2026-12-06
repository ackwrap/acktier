//go:build linux || darwin

package netstack

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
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
	dgramNet, rawNet, bindAddr := "udp4", "ip4:icmp", "0.0.0.0"
	proto := 1
	var request, reply icmp.Type = ipv4.ICMPTypeEcho, ipv4.ICMPTypeEchoReply
	if dst.Is6() {
		dgramNet, rawNet, bindAddr = "udp6", "ip6:ipv6-icmp", "::"
		proto = 58
		request, reply = ipv6.ICMPTypeEchoRequest, ipv6.ICMPTypeEchoReply
	}
	protect := paths != nil && paths.Active() && !dst.IsLoopback()
	conn, rawMode, err := listenEchoSocket(dst, dgramNet, rawNet, bindAddr, proto, paths, protect)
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
	var target net.Addr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(dst, 0))
	if rawMode {
		target = &net.IPAddr{IP: dst.AsSlice()}
	}
	if _, err := conn.WriteTo(wire, target); err != nil {
		return false
	}
	readBuf := make([]byte, max(len(wire)+64, 1500))
	for {
		n, from, err := conn.ReadFrom(readBuf)
		if err != nil {
			return false
		}
		if !echoSourceMatches(from, dst) {
			continue
		}
		msg, err := icmp.ParseMessage(proto, readBuf[:n])
		if err != nil || msg.Type != reply || msg.Code != 0 {
			continue
		}
		// Datagram ICMP sockets rewrite and demultiplex the echo ID in the
		// kernel; raw ICMP sockets receive all host echoes and keep our ID.
		if body, ok := msg.Body.(*icmp.Echo); ok && (!rawMode || body.ID == echo.ID) && body.Seq == echo.Seq && bytes.Equal(body.Data, payload) {
			return true
		}
	}
}

func listenEchoSocket(dst netip.Addr, dgramNet, rawNet, bindAddr string, proto int, paths *underlay.Network, protect bool) (net.PacketConn, bool, error) {
	var conn net.PacketConn
	var err error
	if protect {
		conn, err = listenProtectedEcho(dst, proto, paths)
	} else {
		conn, err = icmp.ListenPacket(dgramNet, bindAddr)
	}
	if err == nil {
		return conn, false, nil
	}
	if !errors.Is(err, syscall.EACCES) && !errors.Is(err, syscall.EPERM) {
		return nil, false, err
	}
	// Use the daemon's own raw-socket permission; leave the host's ping policy intact.
	rawConn, rawErr := listenRawEcho(dst, rawNet, bindAddr, paths, protect)
	if rawErr != nil {
		return nil, false, errors.Join(err, rawErr)
	}
	return rawConn, true, nil
}

func listenRawEcho(dst netip.Addr, rawNet, bindAddr string, paths *underlay.Network, protect bool) (net.PacketConn, error) {
	conn, err := net.ListenPacket(rawNet, bindAddr)
	if err != nil {
		return nil, err
	}
	if protect {
		sc, ok := conn.(syscall.Conn)
		if !ok {
			_ = conn.Close()
			return nil, syscall.EOPNOTSUPP
		}
		raw, err := sc.SyscallConn()
		if err == nil {
			err = paths.ProtectOutbound(raw, dst)
		}
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	return conn, nil
}

func echoSourceMatches(from net.Addr, dst netip.Addr) bool {
	switch src := from.(type) {
	case *net.UDPAddr:
		return src.AddrPort().Addr().Unmap() == dst
	case *net.IPAddr:
		addr, ok := netip.AddrFromSlice(src.IP)
		return ok && addr.Unmap() == dst
	default:
		return false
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
