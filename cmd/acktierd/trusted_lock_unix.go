//go:build darwin || linux

package main

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func lockTrustedSigner(dir string) (*os.File, error) {
	f, err := lockExclusiveFile(filepath.Join(dir, ".signing"))
	if err != nil {
		return nil, fmt.Errorf("lock trusted node signer: %w", err)
	}
	return f, nil
}

func lockExclusiveFile(path string) (*os.File, error) {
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
