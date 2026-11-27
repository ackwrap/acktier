package netstack

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"time"
	"unsafe"

	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"golang.org/x/sys/windows"
)

var (
	iphlpapi        = windows.NewLazySystemDLL("iphlpapi.dll")
	icmpCreateFile  = iphlpapi.NewProc("IcmpCreateFile")
	icmp6CreateFile = iphlpapi.NewProc("Icmp6CreateFile")
	icmpCloseHandle = iphlpapi.NewProc("IcmpCloseHandle")
	icmpSendEcho    = iphlpapi.NewProc("IcmpSendEcho")
	icmpSendEchoEx  = iphlpapi.NewProc("IcmpSendEcho2Ex")
	icmp6SendEcho   = iphlpapi.NewProc("Icmp6SendEcho2")
)

func probeEcho(ctx context.Context, dst netip.Addr, payload []byte, paths *underlay.Network) bool {
	if ctx.Err() != nil || len(payload) > 65535 {
		return false
	}
	var source netip.Addr
	if paths != nil && paths.Active() && !dst.IsLoopback() {
		conn, err := paths.DialContext(ctx, "udp", netip.AddrPortFrom(dst, 9).String())
		if err != nil {
			return false
		}
		source = conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
		_ = conn.Close()
		if !source.IsValid() || source.IsUnspecified() {
			return false
		}
	}
	timeout := echoTimeout
	if deadline, ok := ctx.Deadline(); ok {
		timeout = min(timeout, time.Until(deadline))
	}
	if timeout <= 0 {
		return false
	}
	timeoutMS := uintptr(max(timeout.Milliseconds(), 1))
	create := icmpCreateFile
	if dst.Is6() {
		create = icmp6CreateFile
	}
	handle, _, _ := create.Call()
	if handle == uintptr(windows.InvalidHandle) {
		return false
	}
	defer icmpCloseHandle.Call(handle)

	// Both ICMP_ECHO_REPLY variants fit in 48 bytes and require at least
	// eight extra bytes for possible ICMP errors.
	reply := make([]byte, 64+len(payload))
	if dst.Is4() {
		ip := dst.As4()
		target := uintptr(binary.LittleEndian.Uint32(ip[:]))
		var n uintptr
		if source.IsValid() {
			src := source.As4()
			n, _, _ = icmpSendEchoEx.Call(handle, 0, 0, 0, uintptr(binary.LittleEndian.Uint32(src[:])), target,
				uintptr(unsafe.Pointer(unsafe.SliceData(payload))), uintptr(len(payload)), 0,
				uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), timeoutMS)
		} else {
			n, _, _ = icmpSendEcho.Call(handle, target,
				uintptr(unsafe.Pointer(unsafe.SliceData(payload))), uintptr(len(payload)), 0,
				uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), timeoutMS)
		}
		return n != 0 && binary.LittleEndian.Uint32(reply[4:8]) == 0 && bytes.Equal(reply[:4], ip[:])
	}

	src := windows.RawSockaddrInet6{Family: windows.AF_INET6}
	if source.IsValid() {
		src.Addr = source.As16()
	}
	target := windows.RawSockaddrInet6{Family: windows.AF_INET6, Addr: dst.As16()}
	n, _, _ := icmp6SendEcho.Call(handle, 0, 0, 0, uintptr(unsafe.Pointer(&src)),
		uintptr(unsafe.Pointer(&target)), uintptr(unsafe.Pointer(unsafe.SliceData(payload))),
		uintptr(len(payload)), 0, uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), timeoutMS)
	// IPV6_ADDRESS_EX packs the port and flow info before the address.
	// The following DWORD status is aligned to offset 28.
	return n != 0 && binary.LittleEndian.Uint32(reply[28:32]) == 0 && bytes.Equal(reply[6:22], target.Addr[:])
}
