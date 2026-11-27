package kernelforward

import (
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"

	"github.com/ackwrap/acktier/internal/daemon/linuxnet"
	"github.com/ackwrap/acktier/internal/secfile"
)

func (f *forwarder) recover() error {
	lock, err := linuxnet.Lock("kernel-egress")
	if err != nil {
		return err
	}
	f.lock = lock
	for i, family := range f.families() {
		f.rule[i], err = linuxnet.ExistingRule(family.flag, returnRule())
		if err != nil {
			return err
		}
	}
	f.table, err = linuxnet.OwnedTable(f.nft, tableName, tableOwner, strconv.Itoa(returnMark),
		"classify", "forward", "ingress", "input", "nat", "replies")
	if err != nil {
		return err
	}
	journal := f.lock.Name() + ".sysctls.json"
	if err := secfile.CheckPrivateFile(journal); err == nil {
		data, err := os.ReadFile(journal)
		if err != nil {
			return err
		}
		return json.Unmarshal(data, &f.sysctls)
	} else if !os.IsNotExist(err) {
		return err
	}
	if !f.table {
		return nil
	}
	// Older builds recorded initially disabled forwarding in the firewall
	// itself. Retain that baseline when adopting their table.
	rules, err := linuxnet.Command("", f.nft, "list", "chain", "inet", tableName, "forward")
	if err != nil {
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
