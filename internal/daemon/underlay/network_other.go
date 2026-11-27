//go:build !linux && !darwin && !windows

package underlay

import (
	"context"
	"errors"
	"net/netip"
	"syscall"
)

func bindSocket(syscall.RawConn, string, netip.Addr, *Snapshot, bool) error {
	return errors.New("underlay socket binding is unsupported")
}

func bindListenerSocket(syscall.RawConn, netip.Addr, *Snapshot, bool) error {
	return errors.New("underlay socket binding is unsupported")
}

func discover(context.Context, string) (*Snapshot, error) {
	return nil, errors.New("physical route discovery is unsupported")
}

func watchRouteChanges(context.Context, func()) func() { return func() {} }
