//go:build linux

package tun

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

func IsLinuxSystemDevice(device Device) bool {
	_, ok := device.(*linuxTUN)
	return ok
}

const (
	cIFFTUN    = 0x0001
	cIFFNOPI   = 0x1000
	cTUNSETIFF = 0x400454ca
)

type ifReq struct {
	Name  [16]byte
	Flags uint16
	pad   [22]byte
}

type iptFamilyState struct {
	chainExists   bool // canonical chain may exist in kernel
	hooked        bool // OUTPUT currently jumps to canonical chain
	rulesComplete bool // canonical chain contains the full verified ruleset
	stagingExists bool // a previous release may have left its staging chain
}

func (s iptFamilyState) ready() bool        { return s.chainExists && s.hooked && s.rulesComplete }
func (s iptFamilyState) needsCleanup() bool { return s.chainExists || s.stagingExists }

type linuxTUN struct {
	name                 string
	mtu                  int
	file                 *os.File
	raw                  syscall.RawConn
	offload              *linuxTUNOffload
	routeMu              sync.Mutex
	routes               routeSet
	rules                [2]bool
	marked               [2]bool
	failClosed           [2]bool
	dnsGuard             bool
	dnsGuardDigest       [32]byte
	dnsCurrent           bool
	dnsGuardRecovered    bool
	dnsGuardV4           iptFamilyState
	dnsGuardV6           iptFamilyState
	strictGuard          bool
	strictGuardL2        bool
	strictGuardRecovered bool
	strictGuardProgram   string
	strictGuardL2Program string
	strictGuardDigest    [32]byte
	strictGuardL2Live    string
	strictGuardV4        iptFamilyState
	strictGuardV6        iptFamilyState
	preserveKillSwitch   bool
	dnsCmdFn             func(string, ...string) error
	dnsOutputFn          func(string, ...string) (string, error)
	dnsLookPathFn        func(string) (string, error)
	dnsRestoreFn         func(bin, rules string) error
	nftOwnedFn           func() (bool, error)
	nftInstallFn         func() error
	nftVerifyFn          func() bool
	routeLock            *os.File
	routeRecovered       bool
	addressChanged       bool
	v4, v6               netip.Prefix
}

// CreateOSDevice opens a native Linux /dev/net/tun interface.
func CreateOSDevice(ifName string, mtu int) (Device, error) {
	ifName = interfaceNameOrDefault(ifName)
	if mtu <= 0 {
		mtu = DefaultMTU
	}
	if dev, err := createLinuxOffloadedTUN(ifName, mtu); err == nil {
		return dev, nil
	}
	fd, err := syscall.Open("/dev/net/tun", os.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w (run with sudo/CAP_NET_ADMIN or --tun=memory)", err)
	}

	var req ifReq
	copy(req.Name[:15], ifName)
	req.Flags = cIFFTUN | cIFFNOPI

	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(cTUNSETIFF), uintptr(unsafe.Pointer(&req)))
	if errno != 0 {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("ioctl TUNSETIFF(%s): %w", ifName, errno)
	}

	actualName := cString(req.Name[:])
	if err := syscall.SetNonblock(fd, true); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}

	file := os.NewFile(uintptr(fd), "/dev/net/tun")
	raw, err := file.SyscallConn()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return &linuxTUN{
		name: actualName,
		mtu:  mtu,
		file: file,
		raw:  raw,
	}, nil
}

func cString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

func (d *linuxTUN) Name() string { return d.name }
func (d *linuxTUN) MTU() int     { return d.mtu }

func (d *linuxTUN) ipv6Disabled() bool {
	return linuxInterfaceIPv6Disabled(d.name) || ipv6StackUnavailable()
}

func (d *linuxTUN) ReadPacket(buf []byte) (int, error) {
	if d.offload != nil {
		return d.offload.readPacket(buf, true)
	}
	return d.file.Read(buf)
}

func (d *linuxTUN) TryReadPacket(buf []byte) (int, error) {
	if d.offload != nil {
		return d.offload.readPacket(buf, false)
	}
	var n int
	var readErr error
	err := d.raw.Control(func(fd uintptr) {
		for {
			n, readErr = syscall.Read(int(fd), buf)
			if readErr != syscall.EINTR {
				break
			}
		}
	})
	switch {
	case err != nil:
		return 0, err
	case readErr == syscall.EAGAIN:
		return 0, nil
	case readErr != nil:
		return 0, readErr
	case n == 0:
		return 0, io.EOF
	default:
		return n, nil
	}
}

func (d *linuxTUN) WritePacket(pkt []byte) error {
	if d.offload != nil {
		return d.offload.writePacket(pkt)
	}
	_, err := d.file.Write(pkt)
	return err
}

func (d *linuxTUN) WritePacketBatch(packets [][]byte, offset int) error {
	if d.offload != nil {
		return d.offload.writePacketBatch(packets, offset)
	}
	var errs error
	for _, pkt := range packets {
		if _, err := d.file.Write(pkt[offset:]); err != nil {
			errs = errors.Join(errs, err)
		}
	}
	return errs
}

func (d *linuxTUN) AcceptsBorrowedPackets(dev Device) bool {
	return d == dev
}

func (d *linuxTUN) Configure(ipv4 netip.Prefix, ipv6 netip.Prefix, routes []netip.Prefix) error {
	if err := d.ConfigureAddresses(ipv4, ipv6); err != nil {
		return err
	}
	if ipv4.IsValid() {
		routes = append(append([]netip.Prefix(nil), routes...), ipv4.Masked())
	}
	if ipv6.IsValid() {
		routes = append(routes, ipv6.Masked())
	}
	return d.SyncRoutes(routes)
}

func (d *linuxTUN) ConfigureAddresses(ipv4, ipv6 netip.Prefix) error {
	d.routeMu.Lock()
	defer d.routeMu.Unlock()
	if err := runRouteCommand("ip", "link", "set", "dev", d.name, "mtu", strconv.Itoa(d.mtu), "up"); err != nil {
		return err
	}
	if IPv6Disabled(d) {
		// Linux removes the interface's IPv6 addresses when it is disabled.
		d.addressChanged = d.addressChanged || d.v6.IsValid()
		d.v6 = netip.Prefix{}
		return d.updateAddress("-4", &d.v4, ipv4)
	}
	return errors.Join(d.updateAddress("-4", &d.v4, ipv4), d.updateAddress("-6", &d.v6, ipv6))
}

func (d *linuxTUN) updateAddress(family string, current *netip.Prefix, next netip.Prefix) error {
	if *current == next {
		return nil
	}
	if current.IsValid() {
		d.addressChanged = true
	}
	if next.IsValid() {
		if err := runRouteCommand("ip", family, "addr", "replace", next.String(), "dev", d.name, "noprefixroute"); err != nil {
			return err
		}
	}
	if current.IsValid() {
		if err := runRouteCommand("ip", family, "addr", "del", current.String(), "dev", d.name); err != nil &&
			!strings.Contains(err.Error(), "Cannot assign requested address") && !strings.Contains(err.Error(), "Address not found") {
			return err
		}
	}
	*current = next
	return nil
}

func (d *linuxTUN) Close() error {
	d.routeMu.Lock()
	defer d.routeMu.Unlock()
	var err error
	if d.routeLock != nil {
		err = d.syncNetworkLocked(RoutePlan{PreserveKillSwitch: d.preserveKillSwitch})
	}
	if d.routeLock != nil {
		err = errors.Join(err, d.routeLock.Close())
		d.routeLock = nil
	}
	return errors.Join(err, d.file.Close())
}
