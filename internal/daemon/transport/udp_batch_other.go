//go:build !linux && !windows

package transport

import "net"

type nativeUDPBatch struct{}

func newNativeUDPBatch(net.PacketConn) *nativeUDPBatch { return nil }

func (d *UDPDriver) readNativeBatch() bool { return false }
