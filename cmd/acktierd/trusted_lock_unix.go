//go:build unix

package main

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"

	"github.com/ackwrap/acktier/internal/daemon/trustednode"
)

func lockExclusiveFile(path string) (*os.File, error) {
	return trustednode.LockExclusiveFile(path)
}

func enrollmentLockBusy(err error) bool {
	return errors.Is(err, unix.EWOULDBLOCK)
}
