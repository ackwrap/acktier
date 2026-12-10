//go:build linux

package kernelforward

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/linuxnet"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	deviceName  = "acktier-egress"
	tableName   = egressTableName
	tableOwner  = "AckTier kernel exit forwarding"
	returnTable = linuxnet.KernelReturnTable
	returnMark  = linuxnet.KernelReturnMark
)

type forwarder struct {
	mtu          int
	nft          string
	auto         bool
	deliver      func([]byte)
	deliverBatch func([][]byte)

	mu             sync.RWMutex
	dev            tun.Device
	interfaceIndex int
	active         bool
	table          bool
	lock           *os.File
	routeCount     [2]int
	rule           [2]bool
	sysctls        []sysctlChange
	program        string
	tableDigest    [32]byte
	overlay        types.Overlay
	fallbackReason string
	forwarding     bool
	v4WasOff       bool
	v6WasOff       bool
	hasV6          bool
	packets        atomic.Uint64

	// Optional test hooks (nil in production; default to real OS operations).
	runCmdFn      func(input, program string, args ...string) error
	tableOutputFn func() (string, error)
	ownedTableFn  func() (bool, error)
	readSysctlFn  func(path string) ([]byte, error)
	writeSysctlFn func(path string, data []byte) error
}

type sysctlChange struct {
	Path, Before, After string
}

func New(mtu int, deliver func([]byte)) (Forwarder, error) {
	nft, err := exec.LookPath("nft")
	if err != nil {
		return nil, fmt.Errorf("kernel exit forwarding needs nftables: %w", err)
	}
	return &forwarder{mtu: mtu, nft: nft, deliver: deliver}, nil
}

func NewBatch(mtu int, deliverBatch func([][]byte)) (Forwarder, error) {
	nft, err := exec.LookPath("nft")
	if err != nil {
		return nil, fmt.Errorf("kernel exit forwarding needs nftables: %w", err)
	}
	return &forwarder{mtu: mtu, nft: nft, deliverBatch: deliverBatch}, nil
}

func NewAuto(mtu int, deliver func([]byte)) Forwarder {
	nft, err := exec.LookPath("nft")
	if err != nil {
		return nil
	}
	if _, err := exec.LookPath("ip"); err != nil {
		return nil
	}
	return &forwarder{mtu: mtu, nft: nft, auto: true, deliver: deliver}
}

func NewAutoBatch(mtu int, deliverBatch func([][]byte)) Forwarder {
	nft, err := exec.LookPath("nft")
	if err != nil {
		return nil
	}
	if _, err := exec.LookPath("ip"); err != nil {
		return nil
	}
	return &forwarder{mtu: mtu, nft: nft, auto: true, deliverBatch: deliverBatch}
}

func (f *forwarder) Active() bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.active
}

// OwnsReturnRoute only recognizes direct routes installed on this forwarder's
// live TUN. Other routes in the same policy table must still be checked.
func (f *forwarder) OwnsReturnRoute(r underlay.Route) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if !f.active || r.Table != returnTable || r.Interface != f.interfaceIndex || r.Gateway.IsValid() {
		return false
	}
	if r.Prefix.Addr().Is6() {
		_, v6 := f.overlay.Pools()
		return f.hasV6 && r.Prefix == v6
	}
	return slices.Contains(f.overlay.IPv4Prefixes(), r.Prefix)
}

func (f *forwarder) Sync(routes []netip.Prefix, acl []types.FilterRule, protected netip.Addr, overlay types.Overlay) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(routes) == 0 {
		f.fallbackReason = ""
		return f.stop()
	}
	if f.dev != nil && f.overlay != overlay {
		if err := f.stop(); err != nil {
			return err
		}
	}
	f.overlay = overlay
	if f.auto && f.dev == nil {
		if reason := checkHostForwardFirewall(f.nft); reason != "" {
			f.logFallback(reason)
			return nil
		}
	}
	if f.dev == nil {
		if err := f.start(); err != nil {
			return f.fallbackAfterError(err)
		}
	}
	program := firewall(routes, acl, protected, f.overlay, f.v4WasOff, f.v6WasOff)
	if f.active && program == f.program {
		digest, err := f.readTableDigest(program)
		if err == nil && digest == f.tableDigest {
			return nil
		}
	}
	// Pause injection before replacing rules, including after firewall drift.
	f.active = false
	if f.table {
		owned, err := f.checkOwnedTable()
		if err != nil && !errors.Is(err, linuxnet.ErrForeignTable) {
			// Restore forwarding state without deleting an unverified table.
			return f.fallbackAfterError(fmt.Errorf("inspect kernel forwarding table: %w", err))
		}
		f.table = owned
		if err != nil {
			return f.fallbackAfterError(err)
		}
	}
	update := program
	if f.table {
		update = "delete table inet " + tableName + "\n" + program
	}
	if err := f.runCmd(update, f.nft, "-f", "-"); err != nil {
		return f.fallbackAfterError(err)
	}
	f.table = true
	digest, err := f.readTableDigest(program)
	if err != nil {
		return f.fallbackAfterError(fmt.Errorf("verify installed kernel forwarding table: %w", err))
	}
	if err := f.enableForwarding(); err != nil {
		return f.fallbackAfterError(err)
	}
	f.active, f.program, f.fallbackReason = true, program, ""
	f.tableDigest = digest
	return nil
}

func (f *forwarder) fallbackAfterError(err error) error {
	stopErr := f.stop()
	err = errors.Join(err, stopErr)
	if f.auto && stopErr == nil {
		f.logFallback(err.Error())
		return nil
	}
	return err
}

func (f *forwarder) runCmd(input, program string, args ...string) error {
	if f.runCmdFn != nil {
		return f.runCmdFn(input, program, args...)
	}
	return command(input, program, args...)
}

func (f *forwarder) readSysctl(path string) ([]byte, error) {
	if f.readSysctlFn != nil {
		return f.readSysctlFn(path)
	}
	return os.ReadFile(path)
}

func (f *forwarder) writeSysctl(path string, data []byte) error {
	if f.writeSysctlFn != nil {
		return f.writeSysctlFn(path, data)
	}
	return os.WriteFile(path, data, 0o644)
}

var legacyReturnMark = linuxnet.NFTMark{Chain: "classify", Source: "ct", Mask: returnMark}

func (f *forwarder) checkOwnedTable() (bool, error) {
	if f.ownedTableFn != nil {
		return f.ownedTableFn()
	}
	return linuxnet.OwnedTable(f.nft, tableName, tableOwner, legacyReturnMark,
		"classify", "forward", "ingress", "input", "nat", "replies")
}

func (f *forwarder) readTableDigest(program string) ([32]byte, error) {
	var out string
	var err error
	if f.tableOutputFn != nil {
		out, err = f.tableOutputFn()
	} else {
		out, err = linuxnet.Command("", f.nft, "-j", "list", "table", "inet", tableName)
	}
	if err != nil {
		return [32]byte{}, err
	}
	// Rules are the indented lines in firewall(); chain hook declarations
	// are indented too but do not create a rule.
	rules := 0
	for line := range strings.Lines(program) {
		if strings.HasPrefix(line, "\t") && !strings.HasPrefix(line, "\ttype ") {
			rules++
		}
	}
	return linuxnet.NFTTableDigestWithLayout(out, tableName, tableOwner, legacyReturnMark, rules,
		"classify", "forward", "ingress", "input", "nat", "replies")
}

func (f *forwarder) logFallback(reason string) {
	if reason == f.fallbackReason {
		return
	}
	f.fallbackReason = reason
	log.Printf("[kernelforward] auto mode falling back to userspace gateway: %s", reason)
}

func checkHostForwardFirewall(nft string) string {
	nftJSON, err := linuxnet.Command("", nft, "-j", "list", "ruleset")
	if err != nil {
		return err.Error()
	}
	var legacyDumps []string
	for _, item := range []struct{ proc, bin string }{
		{"/proc/net/ip_tables_names", "iptables-legacy-save"},
		{"/proc/net/ip6_tables_names", "ip6tables-legacy-save"},
	} {
		names, err := os.ReadFile(item.proc)
		if err != nil || !slices.Contains(strings.Fields(string(names)), "filter") {
			continue
		}
		path, err := exec.LookPath(item.bin)
		if err != nil {
			continue
		}
		if dump, err := linuxnet.Command("", path, "-t", "filter"); err == nil {
			legacyDumps = append(legacyDumps, dump)
		}
	}
	return restrictiveForwardReason(nftJSON, legacyDumps...)
}

func (f *forwarder) start() error {
	if _, err := net.InterfaceByName(deviceName); err == nil {
		return errors.New("kernel exit interface name is already in use")
	}
	if f.lock == nil {
		if err := f.recover(); err != nil {
			return err
		}
	}
	v4Off, err := f.forwardingDisabled("/proc/sys/net/ipv4/ip_forward")
	if err != nil {
		return err
	}
	dev, err := tun.CreateOSDevice(deviceName, f.mtu)
	if err != nil {
		return err
	}
	f.dev = dev
	iface, err := net.InterfaceByName(dev.Name())
	if err != nil {
		return err
	}
	f.interfaceIndex = iface.Index
	if err := command("", "ip", "link", "set", "dev", dev.Name(), "mtu", strconv.Itoa(dev.MTU()), "up"); err != nil {
		return err
	}
	v6Off, err := f.forwardingDisabled("/proc/sys/net/ipv6/conf/all/forwarding")
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	f.hasV6 = err == nil && !tun.IPv6Disabled(dev)
	f.v4WasOff, f.v6WasOff = v4Off, f.hasV6 && v6Off
	// Include the gateway mark in reverse-path lookup so an authenticated
	// overlay source resolves to this TUN in the return table.
	if err := f.sysctl("/proc/sys/net/ipv4/conf/"+dev.Name()+"/src_valid_mark", "1"); err != nil {
		return err
	}
	for i, family := range f.families() {
		if family.flag == "-6" && !f.hasV6 {
			continue
		}
		for _, p := range family.prefixes {
			if err := command("", "ip", family.flag, "route", "add", p.String(), "dev", dev.Name(), "table", returnTable); err != nil {
				return err
			}
			f.routeCount[i]++
		}
		if !f.rule[i] {
			if err := command("", "ip", append([]string{family.flag, "rule", "add"}, returnRule()...)...); err != nil {
				return err
			}
			f.rule[i] = true
		}
	}
	go f.readReplies(dev)
	return nil
}

func (f *forwarder) enableForwarding() error {
	if f.forwarding {
		return nil
	}
	if f.hasV6 {
		// Preserve host IPv6 router advertisements when enabling forwarding.
		if f.v6WasOff {
			ifaces, err := net.Interfaces()
			if err != nil {
				return err
			}
			for _, iface := range ifaces {
				if iface.Name == deviceName || iface.Flags&net.FlagLoopback != 0 {
					continue
				}
				path := "/proc/sys/net/ipv6/conf/" + iface.Name + "/accept_ra"
				if value, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(value)) == "1" {
					if err := f.sysctl(path, "2"); err != nil {
						return err
					}
				}
			}
		}
		if err := f.sysctl("/proc/sys/net/ipv6/conf/all/forwarding", "1"); err != nil {
			return err
		}
	}
	if err := f.sysctl("/proc/sys/net/ipv4/ip_forward", "1"); err != nil {
		return err
	}
	f.forwarding = true
	return nil
}

func (f *forwarder) sysctl(path, value string) error {
	raw, err := f.readSysctl(path)
	if err != nil {
		return err
	}
	old := strings.TrimSpace(string(raw))
	if old == value {
		return nil
	}
	pending := append(f.sysctls, sysctlChange{path, old, value})
	if f.lock != nil {
		if err := f.saveSysctls(pending); err != nil {
			return err
		}
	}
	f.sysctls = pending
	return f.writeSysctl(path, []byte(value+"\n"))
}

func (f *forwarder) stop() error {
	f.active = false
	var errs error
	var sysctlErr error
	// Restore forwarding sysctls FIRST and confirm restoration BEFORE tearing down
	// the nftables isolation table so the host is never left forwarding unprotected.
	for i := len(f.sysctls) - 1; i >= 0; i-- {
		change := f.sysctls[i]
		current, err := f.readSysctl(change.Path)
		if err == nil && strings.TrimSpace(string(current)) == change.After {
			err = f.writeSysctl(change.Path, []byte(change.Before+"\n"))
		}
		if err != nil && !os.IsNotExist(err) {
			sysctlErr = errors.Join(sysctlErr, err)
			continue
		}
		f.sysctls = append(f.sysctls[:i], f.sysctls[i+1:]...)
	}
	if f.lock != nil {
		errs = errors.Join(errs, f.saveSysctls(f.sysctls))
	}
	errs = errors.Join(errs, sysctlErr)
	forwardingSafe := sysctlErr == nil && len(f.sysctls) == 0
	if forwardingSafe {
		f.forwarding = false
	}
	// Only remove the firewall protection table once forwarding state is confirmed restored.
	if f.table && forwardingSafe {
		owned, err := f.checkOwnedTable()
		if err != nil && !errors.Is(err, linuxnet.ErrForeignTable) {
			errs = errors.Join(errs, err)
		} else if !owned {
			f.table = false
		} else if err := f.runCmd("", f.nft, "delete", "table", "inet", tableName); err != nil && !linuxnet.Missing(err) {
			errs = errors.Join(errs, err)
		} else {
			f.table = false
		}
	}
	for i, family := range f.families() {
		if f.rule[i] {
			err := f.runCmd("", "ip", append([]string{family.flag, "rule", "del"}, returnRule()...)...)
			if err == nil || linuxnet.Missing(err) {
				f.rule[i] = false
			} else {
				errs = errors.Join(errs, err)
			}
		}
		if f.dev != nil {
			for _, p := range family.prefixes[:f.routeCount[i]] {
				if err := f.runCmd("", "ip", family.flag, "route", "del", p.String(), "dev", f.dev.Name(), "table", returnTable); err != nil && !linuxnet.Missing(err) {
					errs = errors.Join(errs, err)
				}
			}
		}
	}
	if f.dev != nil {
		errs = errors.Join(errs, f.dev.Close())
		f.dev = nil
		f.routeCount = [2]int{}
	}
	if errs == nil && !f.table && f.lock != nil {
		errs = f.lock.Close()
		f.lock = nil
	}
	return errs
}

type returnFamily struct {
	flag     string
	prefixes []netip.Prefix
}

func (f *forwarder) families() [2]returnFamily {
	_, v6 := f.overlay.Pools()
	return [2]returnFamily{
		{"-4", f.overlay.IPv4Prefixes()},
		{"-6", []netip.Prefix{v6}},
	}
}

func returnRule() []string {
	return linuxnet.KernelReturnRule()
}

func (f *forwarder) forwardingDisabled(path string) (bool, error) {
	for _, change := range f.sysctls {
		if change.Path == path {
			return change.Before == "0", nil
		}
	}
	b, err := os.ReadFile(path)
	return strings.TrimSpace(string(b)) == "0", err
}

func command(input, program string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, args...)
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", program, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func validKernelPacket(raw []byte) bool {
	// Never hand IPv4 source-routing options to the host kernel.
	return len(raw) >= 20 && (raw[0]>>4 != 4 || raw[0]&15 == 5)
}

func (f *forwarder) HandlePacket(raw []byte) bool {
	if !validKernelPacket(raw) {
		return false
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	if !f.active || f.dev.WritePacket(raw) != nil {
		return false
	}
	f.packets.Add(1)
	return true
}

func (f *forwarder) HandlePacketBatch(packets [][]byte, offset int) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if !f.active || offset < 0 {
		return
	}
	valid := packets[:0]
	for _, p := range packets {
		if len(p) >= offset && validKernelPacket(p[offset:]) {
			valid = append(valid, p)
		}
	}
	if len(valid) == 0 {
		return
	}
	if writer, ok := f.dev.(tun.PacketBatchWriter); ok {
		if err := writer.WritePacketBatch(valid, offset); err == nil {
			f.packets.Add(uint64(len(valid)))
		}
		return // A failed batch may already have written a prefix.
	}
	for _, p := range valid {
		if f.dev.WritePacket(p[offset:]) == nil {
			f.packets.Add(1)
		}
	}
}

func (f *forwarder) readReplies(dev tun.Device) {
	ReadReplyBursts(dev, func(pkts [][]byte) {
		f.mu.RLock()
		active := f.active && f.dev == dev
		f.mu.RUnlock()
		if !active {
			return
		}
		if f.deliverBatch != nil {
			f.deliverBatch(pkts)
			return
		}
		if f.deliver != nil {
			for _, pkt := range pkts {
				f.deliver(pkt)
			}
		}
	})
}

func (f *forwarder) Stats() uint64 { return f.packets.Load() }
