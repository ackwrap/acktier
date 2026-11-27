//go:build linux

package dns

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/ackwrap/acktier/internal/secfile"
)

// SystemDNS owns the tunnel link settings and, where applications bypass
// the systemd-resolved stub, a reversible resolv.conf override.
type SystemDNS struct {
	resolverTarget
	resolvedLink string
	resolvedAddr netip.Addr
	before       *resolverFile
	path         string
	lock         *os.File
}

type resolverFile struct {
	Data []byte      `json:"data"`
	Mode os.FileMode `json:"mode"`
	Link string      `json:"link,omitempty"`
}

const resolvConf = "/etc/resolv.conf"

const resolverHeader = "# AckTier exit DNS\nnameserver "

func resolverContents(addr netip.Addr) []byte {
	return []byte(resolverHeader + addr.String() + "\n")
}

func ownsResolver(data []byte) bool {
	raw, ok := bytes.CutPrefix(data, []byte(resolverHeader))
	if !ok {
		return false
	}
	addr, err := netip.ParseAddr(strings.TrimSuffix(string(raw), "\n"))
	return err == nil && addr.Is4() && bytes.Equal(data, resolverContents(addr))
}

// ReadPhysicalResolvConf supplies the bootstrap resolver even when a previous
// process left the managed exit override in place.
func ReadPhysicalResolvConf() ([]byte, error) {
	return readPhysicalResolvConf(resolvConf)
}

func readPhysicalResolvConf(path string) ([]byte, error) {
	current, err := os.ReadFile(path)
	if err != nil || !ownsResolver(current) {
		return current, err
	}
	before, err := readResolverBackup(path)
	if err != nil {
		return nil, err
	}
	if before.Link != "" {
		target := before.Link
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(path), target)
		}
		if live, err := os.ReadFile(target); err == nil && !ownsResolver(live) {
			return live, nil
		}
	}
	return before.Data, nil
}

func (d *SystemDNS) Enable(iface string) error {
	if d.resolvedLink != "" || d.lock != nil {
		return d.Refresh()
	}
	if _, err := dnsCommand("resolvectl", "status", iface); err == nil {
		d.resolvedLink = iface
		if err := d.syncResolved(true); err != nil {
			return errors.Join(err, d.Disable())
		}
	}
	if err := d.ensureFile(); err != nil {
		return errors.Join(fmt.Errorf("configure %s for exit DNS: %w", resolvConf, err), d.Disable())
	}
	return nil
}

// Refresh also handles DNS-domain-only changes from DHCP or another link
// manager, which need not produce a route/interface event.
func (d *SystemDNS) Refresh() error {
	if d.resolvedLink != "" {
		if err := d.syncResolved(false); err != nil {
			return err
		}
	} else if d.before == nil {
		return nil
	}
	return d.ensureFile()
}

func (d *SystemDNS) ensureFile() error {
	path := d.resolverPath()
	entry, err := os.Lstat(path)
	if err != nil {
		return err
	}
	var link string
	stat := entry
	if entry.Mode()&os.ModeSymlink != 0 {
		link, err = os.Readlink(path)
		if err != nil {
			return err
		}
		stat, err = os.Stat(path)
		if err != nil {
			return err
		}
	}
	if !stat.Mode().IsRegular() {
		return errors.New("resolv.conf must resolve to a regular file")
	}
	current, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if d.resolvedLink != "" && usesResolvedStub(current) {
		if d.lock == nil {
			return nil
		}
		return d.restoreFile()
	}
	if d.lock == nil {
		d.lock, err = lockSystemDNS(resolverBackup(path) + ".lock")
		if err != nil {
			return err
		}
		// Recheck the file after acquiring ownership. A previous holder
		// could have restored it between the initial read and this lock.
		return d.ensureFile()
	}
	want := resolverContents(d.resolverAddr())
	if ownsResolver(current) {
		if d.before == nil {
			before, err := readResolverBackup(path)
			if err != nil {
				return fmt.Errorf("resolv.conf has an AckTier override but its original configuration cannot be read: %w", err)
			}
			d.before = before
		}
		if bytes.Equal(current, want) {
			return nil
		}
		return replaceResolverFile(path, resolverFile{Data: want, Mode: stat.Mode().Perm()})
	}
	mode := stat.Mode().Perm()
	before := &resolverFile{Data: current, Mode: mode, Link: link}
	data, err := json.Marshal(before)
	if err != nil {
		return err
	}
	if err := secfile.WritePrivate(resolverBackup(path), data); err != nil {
		return err
	}
	d.before = before
	if err := syncResolverDir(path); err != nil {
		return err
	}
	// Replace the directory entry so resolver managers can keep updating the
	// target of an existing symlink while the exit owns /etc/resolv.conf.
	return replaceResolverFile(path, resolverFile{Data: want, Mode: mode})
}

func (d *SystemDNS) Disable() error {
	var fileErr error
	if d.lock == nil {
		// The journal is shared by instances that use the same resolver
		// file. A stopped instance must leave a live owner's override alone.
		backup := resolverBackup(d.resolverPath())
		if _, err := os.Lstat(backup); err == nil {
			d.lock, fileErr = lockSystemDNS(backup + ".lock")
			if errors.Is(fileErr, errSystemDNSOwned) {
				fileErr = nil
			}
		} else if !os.IsNotExist(err) {
			fileErr = err
		}
	}
	var resolvedErr error
	if d.resolvedLink != "" {
		_, resolvedErr = dnsCommand("resolvectl", "revert", d.resolvedLink)
		if resolvedErr == nil {
			d.resolvedLink = ""
			d.resolvedAddr = netip.Addr{}
		}
	}
	if d.lock != nil {
		fileErr = errors.Join(d.restoreFile(), d.lock.Close())
		// Re-read the journal if a subsequent attempt needs to retry cleanup.
		d.lock, d.before = nil, nil
	}
	return errors.Join(resolvedErr, fileErr)
}

func (d *SystemDNS) restoreFile() error {
	path := d.resolverPath()
	stat, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err == nil && stat.Mode().IsRegular() {
		current, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if ownsResolver(current) {
			if d.before == nil {
				d.before, err = readResolverBackup(path)
				if err != nil {
					return fmt.Errorf("restore original %s: %w", path, err)
				}
			}
			if err := replaceResolverFile(path, *d.before); err != nil {
				return err
			}
		}
	}
	if err := os.Remove(resolverBackup(path)); err != nil && !os.IsNotExist(err) {
		return err
	}
	d.before = nil
	return nil
}

func (d *SystemDNS) resolverPath() string {
	if d.path != "" {
		return d.path
	}
	return resolvConf
}

func resolverBackup(path string) string {
	return filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".acktier-backup")
}

func readResolverBackup(path string) (*resolverFile, error) {
	path = resolverBackup(path)
	if err := secfile.CheckPrivateFile(path); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var before resolverFile
	if err := json.Unmarshal(data, &before); err != nil {
		return nil, err
	}
	if before.Mode != before.Mode.Perm() || ownsResolver(before.Data) {
		return nil, errors.New("invalid original resolver configuration")
	}
	return &before, nil
}

func usesResolvedStub(data []byte) bool {
	found := false
	for line := range strings.Lines(string(data)) {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			if fields[1] != "127.0.0.53" && fields[1] != "127.0.0.54" {
				return false
			}
			found = true
		}
	}
	return found
}

func replaceResolverFile(path string, config resolverFile) error {
	if config.Link != "" {
		dir, err := os.MkdirTemp(filepath.Dir(path), ".acktier-resolv-*")
		if err != nil {
			return err
		}
		defer os.Remove(dir)
		link := filepath.Join(dir, "resolv.conf")
		if err := os.Symlink(config.Link, link); err != nil {
			return err
		}
		defer os.Remove(link)
		if err := os.Rename(link, path); err != nil {
			return err
		}
		return syncResolverDir(path)
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".acktier-resolv-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := f.Chmod(config.Mode); err != nil {
		_ = f.Close()
		return err
	}
	if _, err = f.Write(config.Data); err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncResolverDir(path)
}

func syncResolverDir(path string) error {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
