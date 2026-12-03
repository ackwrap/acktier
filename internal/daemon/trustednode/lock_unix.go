//go:build unix

package trustednode

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func LockSigner(dir string) (*os.File, error) {
	f, err := LockExclusiveFile(filepath.Join(dir, ".signing"))
	if err != nil {
		return nil, fmt.Errorf("lock trusted node signer: %w", err)
	}
	return f, nil
}

func LockExclusiveFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
