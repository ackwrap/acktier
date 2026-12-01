package kernelforward

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/ackwrap/acktier/internal/daemon/linuxnet"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/secfile"
	"golang.org/x/sys/unix"
)

// RecoverStale restores kernel forwarding resources left by a dead daemon
// before the new daemon decides whether it will forward in the kernel at all.
func RecoverStale(device tun.Device) error {
	if !tun.IsLinuxSystemDevice(device) {
		return nil
	}
	nft, _ := exec.LookPath("nft")
	f := &forwarder{nft: nft}
	err := f.recover()
	if errors.Is(err, unix.EWOULDBLOCK) {
		return nil // The resources belong to a running daemon.
	}
	err = errors.Join(err, f.stop())
	if f.lock != nil {
		err = errors.Join(err, f.lock.Close())
	}
	return err
}

func (f *forwarder) recover() error {
	lock, err := linuxnet.Lock("kernel-egress")
	if err != nil {
		return err
	}
	f.lock = lock
	return f.recoverLocked()
}

func (f *forwarder) recoverLocked() error {
	if err := f.loadSysctlJournal(); err != nil {
		// Do not overwrite an unreadable journal or dismantle the firewall.
		lock := f.lock
		f.lock = nil
		return errors.Join(err, lock.Close())
	}
	var inspectErr error
	if _, err := exec.LookPath("ip"); err == nil {
		for i, family := range f.families() {
			f.rule[i], err = linuxnet.ExistingRule(family.flag, returnRule())
			if err != nil && !(family.flag == "-6" && strings.Contains(err.Error(), "Address family not supported")) {
				inspectErr = errors.Join(inspectErr, err)
			}
		}
	} else if len(f.sysctls) != 0 {
		inspectErr = errors.Join(inspectErr, err)
	}
	if f.nft == "" {
		if len(f.sysctls) != 0 || f.rule[0] || f.rule[1] {
			inspectErr = errors.Join(inspectErr, errors.New("nft is required to verify stale kernel forwarding rules"))
		}
		return inspectErr
	}
	owned, err := f.checkOwnedTable()
	f.table = owned
	if err != nil {
		// A foreign table is never removed. A saved AckTier sysctl journal
		// is still restored independently by stop.
		if !errors.Is(err, linuxnet.ErrForeignTable) || len(f.sysctls) != 0 {
			inspectErr = errors.Join(inspectErr, err)
		}
		return inspectErr
	}
	if len(f.sysctls) != 0 || !f.table {
		return inspectErr
	}
	return errors.Join(inspectErr, f.recoverLegacySysctls())
}

func (f *forwarder) loadSysctlJournal() error {
	journal := f.lock.Name() + ".sysctls.json"
	if err := secfile.CheckPrivateFile(journal); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	data, err := os.ReadFile(journal)
	if err != nil {
		return err
	}
	var changes []sysctlChange
	if err := json.Unmarshal(data, &changes); err != nil {
		return fmt.Errorf("read kernel forwarding recovery journal: %w", err)
	}
	f.sysctls = changes
	return nil
}

func (f *forwarder) recoverLegacySysctls() error {
	// Older builds recorded initially disabled forwarding in the firewall
	// itself. Retain that baseline when adopting their table.
	rules, err := linuxnet.Command("", f.nft, "list", "chain", "inet", tableName, "forward")
	if err != nil {
		// Without the older baseline, stop must not remove this table.
		f.table = false
		return err
	}
	for line := range strings.Lines(rules) {
		switch strings.TrimSpace(line) {
		case "meta nfproto ipv4 drop":
			f.sysctls = append(f.sysctls, sysctlChange{"/proc/sys/net/ipv4/ip_forward", "0", "1"})
		case "meta nfproto ipv6 drop":
			f.sysctls = append(f.sysctls, sysctlChange{"/proc/sys/net/ipv6/conf/all/forwarding", "0", "1"})
		}
	}
	return f.saveSysctls(f.sysctls)
}

func (f *forwarder) saveSysctls(changes []sysctlChange) error {
	journal := f.lock.Name() + ".sysctls.json"
	if len(changes) == 0 {
		err := os.Remove(journal)
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	data, err := json.Marshal(changes)
	if err != nil {
		return err
	}
	if err := secfile.WritePrivate(journal, data); err != nil {
		return errors.New("persist kernel exit forwarding settings: " + err.Error())
	}
	return nil
}
