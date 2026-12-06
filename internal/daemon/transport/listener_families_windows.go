package transport

import "golang.org/x/sys/windows"

func socketAcceptsMappedIPv4(fd uintptr) bool {
	only6, err := windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, windows.IPV6_V6ONLY)
	return err == nil && only6 == 0
}
