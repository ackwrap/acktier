package dns

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestResolverFileRecoveryAfterRestart(t *testing.T) {
	for _, mode := range []struct {
		name   string
		link   bool
		resume bool
	}{
		{name: "stopped/file"},
		{name: "stopped/symlink", link: true},
		{name: "resume/file", resume: true},
		{name: "resume/symlink", link: true, resume: true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "resolv.conf")
			target := path
			if mode.link {
				target = filepath.Join(dir, "dhcp-resolv.conf")
				if err := os.Symlink(filepath.Base(target), path); err != nil {
					t.Fatal(err)
				}
			}
			want := []byte("nameserver 192.0.2.53\nsearch corp.example\n")
			if err := os.WriteFile(target, want, 0o640); err != nil {
				t.Fatal(err)
			}
			old := SystemDNS{path: path}
			if err := old.ensureFile(); err != nil {
				t.Fatal(err)
			}
			nextResolver := netip.MustParseAddr("10.77.77.53")
			old.SetResolver(nextResolver)
			if err := old.ensureFile(); err != nil {
				t.Fatal(err)
			}
			if got, err := readPhysicalResolvConf(path); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("physical bootstrap DNS = %q (%v)", got, err)
			}
			newProcess := SystemDNS{path: path}
			if err := newProcess.Disable(); err != nil {
				t.Fatal(err)
			}
			if data, err := os.ReadFile(path); err != nil || !slices.Equal(data, resolverContents(nextResolver)) {
				t.Fatalf("another process reset the active resolver: %q (%v)", data, err)
			}
			// The old process exits without restoring its configuration.
			if err := old.lock.Close(); err != nil {
				t.Fatal(err)
			}
			if mode.resume {
				if err := newProcess.ensureFile(); err != nil {
					t.Fatal(err)
				}
			}
			if err := newProcess.Disable(); err != nil {
				t.Fatal(err)
			}
			if current, err := os.ReadFile(path); err != nil || !bytes.Equal(current, want) {
				t.Fatalf("restored resolver = %q (%v)", current, err)
			}
			if mode.link {
				if link, err := os.Readlink(path); err != nil || link != filepath.Base(target) {
					t.Fatalf("restored symlink = %q (%v)", link, err)
				}
			}
			if _, err := os.Stat(resolverBackup(path)); !os.IsNotExist(err) {
				t.Fatalf("backup not removed after successful restore: %v", err)
			}
		})
	}
}
