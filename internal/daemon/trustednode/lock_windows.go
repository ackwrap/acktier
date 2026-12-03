package trustednode

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func LockSigner(dir string) (*os.File, error) {
	f, err := LockExclusiveFile(filepath.Join(dir, ".signing"))
	if err != nil {
		return nil, fmt.Errorf("lock trusted node signer: %w", err)
	}
	return f, nil
}

func LockExclusiveFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := windows.LockFileEx(
		windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0, new(windows.Overlapped),
	); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
