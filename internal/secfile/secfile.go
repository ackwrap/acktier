package secfile

import (
	"fmt"
	"os"
	"path/filepath"
)

// WritePrivate replaces a secret file using a temporary file that is private
// from creation. The parent directory must be controlled by the caller.
func WritePrivate(path string, data []byte) error {
	return writePrivate(path, data, os.Rename)
}

// WriteNewPrivate installs a complete private file without replacing another
// writer's file at path.
func WriteNewPrivate(path string, data []byte) error {
	return writePrivate(path, data, installNewPrivate)
}

func writePrivate(path string, data []byte, install func(string, string) error) error {
	if path == "" {
		return fmt.Errorf("secfile: empty path")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := createPrivateTemp(dir)
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return install(tmp, path)
}
