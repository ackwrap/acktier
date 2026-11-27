package dns

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/ackwrap/acktier/internal/secfile"
)

// Network-service DNS survives reboot, unlike the utun and its routes.
const darwinDNSJournal = "/var/db/acktier/exit-dns.json"

type SystemDNS struct {
	previous map[string][]string
	lock     *os.File
	journal  string
	command  func(...string) (string, error)
}

func (d *SystemDNS) Enable(_ string) error {
	if err := d.openJournal(); err != nil {
		return err
	}
	return d.Refresh()
}

func (d *SystemDNS) Refresh() error {
	if d.lock == nil {
		return nil
	}
	services, err := d.networkServices()
	if err != nil {
		return err
	}
	var errs error
	for service, enabled := range services {
		if !enabled {
			continue
		}
		current, err := d.serviceDNS(service)
		if err != nil {
			errs = errors.Join(errs, err)
			continue
		}
		if isDarwinMagicDNS(current) {
			continue
		}
		before, hadBackup := d.previous[service]
		d.previous[service] = current
		// Save before writing to SystemConfiguration, including for a
		// network service that appears after the exit was enabled.
		if err := d.saveJournal(); err != nil {
			if hadBackup {
				d.previous[service] = before
			} else {
				delete(d.previous, service)
			}
			return errors.Join(errs, err)
		}
		errs = errors.Join(errs, d.setServiceDNS(service, []string{MagicDNSIPv4.String()}))
	}
	return errs
}

func (d *SystemDNS) Disable() (err error) {
	if d.lock == nil {
		if _, err := os.Lstat(d.journalPath()); err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if err := d.openJournal(); err != nil {
			if errors.Is(err, errSystemDNSOwned) {
				return nil
			}
			return err
		}
	}
	defer func() {
		err = errors.Join(err, d.lock.Close())
		d.lock, d.previous = nil, nil
	}()
	if len(d.previous) == 0 {
		return nil
	}
	services, err := d.networkServices()
	if err != nil {
		return err
	}
	var errs error
	for service, before := range d.previous {
		if _, exists := services[service]; !exists {
			// networksetup addresses services in the current location.
			// Keep the backup if the service isn't presently available.
			continue
		}
		current, err := d.serviceDNS(service)
		if err == nil && isDarwinMagicDNS(current) {
			err = d.setServiceDNS(service, before)
		}
		if err != nil {
			errs = errors.Join(errs, err)
			continue
		}
		delete(d.previous, service)
	}
	return errors.Join(errs, d.saveJournal())
}

func (d *SystemDNS) journalPath() string {
	if d.journal != "" {
		return d.journal
	}
	return darwinDNSJournal
}

func (d *SystemDNS) openJournal() error {
	if d.lock != nil {
		return nil
	}
	path := d.journalPath()
	if err := secfile.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return err
	}
	lock, err := lockSystemDNS(path + ".lock")
	if err != nil {
		return err
	}
	previous, err := readDarwinDNSJournal(path)
	if err != nil {
		return errors.Join(err, lock.Close())
	}
	d.lock, d.previous = lock, previous
	return nil
}

func readDarwinDNSJournal(path string) (map[string][]string, error) {
	previous := make(map[string][]string)
	if err := secfile.CheckPrivateFile(path); err != nil {
		if os.IsNotExist(err) {
			return previous, nil
		}
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &previous); err != nil || previous == nil {
		return nil, errors.Join(fmt.Errorf("invalid macOS exit DNS backup %s", path), err)
	}
	for service, servers := range previous {
		for _, server := range servers {
			if _, err := netip.ParseAddr(server); err != nil {
				return nil, fmt.Errorf("invalid original DNS server for %q in %s: %w", service, path, err)
			}
		}
	}
	return previous, nil
}

func (d *SystemDNS) saveJournal() error {
	path := d.journalPath()
	if len(d.previous) == 0 {
		if err := os.Remove(path); !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	data, err := json.Marshal(d.previous)
	if err != nil {
		return err
	}
	if err := secfile.WritePrivate(path, data); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func (d *SystemDNS) networksetup(args ...string) (string, error) {
	if d.command != nil {
		return d.command(args...)
	}
	return dnsCommand("/usr/sbin/networksetup", args...)
}

func (d *SystemDNS) networkServices() (map[string]bool, error) {
	out, err := d.networksetup("-listallnetworkservices")
	if err != nil {
		return nil, err
	}
	services := make(map[string]bool)
	_, names, _ := strings.Cut(out, "\n")
	for line := range strings.Lines(names) {
		name, disabled := strings.CutPrefix(strings.TrimSpace(line), "*")
		if name = strings.TrimSpace(name); name != "" {
			services[name] = !disabled
		}
	}
	return services, nil
}

func (d *SystemDNS) setServiceDNS(service string, servers []string) error {
	if len(servers) == 0 {
		servers = []string{"Empty"}
	}
	if out, err := d.networksetup(append([]string{"-setdnsservers", service}, servers...)...); err != nil {
		return fmt.Errorf("set DNS for %q: %w", service, err)
	} else if strings.Contains(out, "** Error:") {
		return fmt.Errorf("set DNS for %q: %s", service, out)
	}
	return nil
}

func (d *SystemDNS) serviceDNS(service string) ([]string, error) {
	out, err := d.networksetup("-getdnsservers", service)
	if err != nil {
		return nil, fmt.Errorf("read DNS for %q: %w", service, err)
	}
	if strings.HasPrefix(out, "There aren't any DNS Servers set on ") {
		return nil, nil
	}
	var addresses []string
	for _, field := range strings.Fields(out) {
		if _, err := netip.ParseAddr(field); err != nil {
			return nil, fmt.Errorf("unexpected DNS configuration for %q: %s", service, out)
		}
		addresses = append(addresses, field)
	}
	return addresses, nil
}

func isDarwinMagicDNS(servers []string) bool {
	return len(servers) == 1 && servers[0] == MagicDNSIPv4.String()
}
