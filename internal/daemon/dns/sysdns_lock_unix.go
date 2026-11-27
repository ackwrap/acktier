//go:build darwin || linux

package dns

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

var errSystemDNSOwned = errors.New("another AckTier process owns system DNS")

func lockSystemDNS(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, errSystemDNSOwned
		}
		return nil, err
	}
	return f, nil
}
