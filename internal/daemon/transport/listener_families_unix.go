//go:build unix

package transport

import "golang.org/x/sys/unix"

func socketAcceptsMappedIPv4(fd uintptr) bool {
	only6, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_V6ONLY)
	return err == nil && only6 == 0
}
