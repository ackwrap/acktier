//go:build !unix && !windows

package transport

func socketAcceptsMappedIPv4(uintptr) bool { return false }
