package main

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"

	"github.com/ackwrap/acktier/internal/daemon/trustednode"
)

func lockExclusiveFile(path string) (*os.File, error) {
	return trustednode.LockExclusiveFile(path)
}

func enrollmentLockBusy(err error) bool {
	return errors.Is(err, windows.ERROR_LOCK_VIOLATION)
}
