//go:build !windows

package secfile

import (
	"os"
	"path/filepath"
)

func createPrivateTemp(dir string) (*os.File, error) {
	return os.CreateTemp(dir, ".acktier-*")
}

func installNewPrivate(tmp, path string) error {
	if err := os.Link(tmp, path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
