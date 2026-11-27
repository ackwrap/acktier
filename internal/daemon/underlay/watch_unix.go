//go:build linux || darwin

package underlay

import (
	"context"
	"os"

	"golang.org/x/sys/unix"
)

func readRouteEvents(ctx context.Context, fd int, notify func()) func() {
	f := os.NewFile(uintptr(fd), "route events")
	if f == nil {
		_ = unix.Close(fd)
		return func() {}
	}
	stop := context.AfterFunc(ctx, func() { _ = f.Close() })
	go func() {
		defer f.Close()
		buf := make([]byte, 8192)
		for {
			if _, err := f.Read(buf); err != nil {
				return
			}
			notify()
		}
	}()
	return func() {
		stop()
		_ = f.Close()
	}
}
