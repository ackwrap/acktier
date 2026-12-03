//go:build unix

package main

import (
	"os"

	"github.com/ackwrap/acktier/internal/daemon/trustednode"
)

func lockExclusiveFile(path string) (*os.File, error) {
	return trustednode.LockExclusiveFile(path)
}
