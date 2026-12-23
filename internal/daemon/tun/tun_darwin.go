//go:build darwin

package tun

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	utunControlName = "com.apple.net.utun_control"
	ctlIOCGINFO     = 0xc0644e03
	afSysControl    = 2
	sysprotoControl = 2
	utunOptIfname   = 2
)

type ctlInfo struct {
	CtlID   uint32
	CtlName [96]byte
}

type sockaddrCtl struct {
	ScLen      uint8
	ScFamily   uint8
	SsSysaddr  uint16
	ScID       uint32
	ScUnit     uint32
	ScReserved [5]uint32
}

type darwinTUN struct {
	name               string
	mtu                int
	file               *os.File
	raw                syscall.RawConn
	routeMu            sync.Mutex
	routes             routeSet
	hosts              darwinHostRoutes
	scopes             map[darwinScopeKey]darwinScopedPath
	pfToken            string
	strictPFProgram    string
	strictPFLive       string
	strictPFActive     bool
	preserveKillSwitch bool
	v4, v6             netip.Prefix
}

// CreateOSDevice opens a native macOS kernel utun interface.
func CreateOSDevice(_ string, mtu int) (Device, error) {
	if mtu <= 0 {
		mtu = DefaultMTU
	}
	fd, err := syscall.Socket(syscall.AF_SYSTEM, syscall.SOCK_DGRAM, sysprotoControl)
	if err != nil {
		return nil, fmt.Errorf("utun socket: %w (run with sudo)", err)
	}

	var info ctlInfo
	copy(info.CtlName[:], utunControlName)
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(ctlIOCGINFO), uintptr(unsafe.Pointer(&info)))
	if errno != 0 {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("ioctl CTLIOCGINFO: %w", errno)
	}

	sc := sockaddrCtl{
		ScLen:     uint8(unsafe.Sizeof(sockaddrCtl{})),
		ScFamily:  syscall.AF_SYSTEM,
		SsSysaddr: afSysControl,
		ScID:      info.CtlID,
		ScUnit:    0, // dynamic utunN assignment
	}
	_, _, errno = syscall.RawSyscall(
		syscall.SYS_CONNECT,
		uintptr(fd),
		uintptr(unsafe.Pointer(&sc)),
		uintptr(sc.ScLen),
	)
	if errno != 0 {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("connect utun: %w", errno)
	}

	var ifNameBuf [32]byte
	ifNameLen := uint32(len(ifNameBuf))
	_, _, errno = syscall.Syscall6(
		syscall.SYS_GETSOCKOPT,
		uintptr(fd),
		sysprotoControl,
		utunOptIfname,
		uintptr(unsafe.Pointer(&ifNameBuf[0])),
		uintptr(unsafe.Pointer(&ifNameLen)),
		0,
	)
	if errno != 0 {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("getsockopt UTUN_OPT_IFNAME: %w", errno)
	}
	actualName := string(ifNameBuf[:ifNameLen-1])
	if err := syscall.SetNonblock(fd, true); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	file := os.NewFile(uintptr(fd), actualName)
	raw, err := file.SyscallConn()
	if err != nil {
		_ = file.Close()
		return nil, err
	}

	return &darwinTUN{
		name: actualName,
		mtu:  mtu,
		file: file, raw: raw,
	}, nil
}

func (d *darwinTUN) Name() string { return d.name }
func (d *darwinTUN) MTU() int     { return d.mtu }

// utun prefixes each datagram with a network-order address family.
// Scatter the header separately so the engine owns the IP bytes directly.
func (d *darwinTUN) readPackets(dsts [][]byte, sizes []int, wait bool) (int, error) {
	limit := min(len(dsts), len(sizes))
	var count int
	var opErr error
	err := d.raw.Read(func(fd uintptr) bool {
		var header [4]byte
		for count < limit {
			n, _, flags, _, err := unix.RecvmsgBuffers(int(fd), [][]byte{header[:], dsts[count]}, nil, unix.MSG_DONTWAIT)
			if err == unix.EINTR {
				continue
			}
			if err == unix.EAGAIN {
				return !wait || count != 0
			}
			if err != nil {
				opErr = err
				return true
			}
			if n == 0 {
				opErr = io.EOF
				return true
			}
			if n <= 4 || flags&unix.MSG_TRUNC != 0 {
				opErr = io.ErrShortBuffer
				return true
			}
			sizes[count] = n - 4
			count++
		}
		return true
	})
	if err != nil {
		return count, err
	}
	return count, opErr
}

func (d *darwinTUN) ReadPacket(buf []byte) (int, error) {
	var sizes [1]int
	_, err := d.readPackets([][]byte{buf}, sizes[:], true)
	return sizes[0], err
}
func (d *darwinTUN) TryReadPacket(buf []byte) (int, error) {
	var sizes [1]int
	_, err := d.TryReadPacketBatch([][]byte{buf}, sizes[:])
	return sizes[0], err
}
func (d *darwinTUN) TryReadPacketBatch(dsts [][]byte, sizes []int) (int, error) {
	return d.readPackets(dsts, sizes, false)
}
func (d *darwinTUN) WritePacket(pkt []byte) error {
	return d.WritePacketBatch([][]byte{pkt}, 0)
}
func (d *darwinTUN) WritePacketBatch(packets [][]byte, offset int) error {
	i := 0
	var opErr error
	err := d.raw.Write(func(fd uintptr) bool {
		for i < len(packets) {
			raw := packets[i]
			if len(raw) <= offset {
				i++
				continue
			}
			header := [4]byte{0, 0, 0, syscall.AF_INET}
			if raw[offset]>>4 == 6 {
				header[3] = syscall.AF_INET6
			}
			var n int
			var err error
			if offset >= 4 {
				copy(raw[offset-4:offset], header[:])
				n, err = unix.Write(int(fd), raw[offset-4:])
			} else {
				n, err = unix.SendmsgBuffers(int(fd), [][]byte{header[:], raw[offset:]}, nil, nil, 0)
			}
			if err == unix.EINTR {
				continue
			}
			if err == unix.EAGAIN {
				return false
			}
			if err == nil && n != len(raw)-offset+4 {
				err = io.ErrShortWrite
			}
			if err != nil && opErr == nil {
				opErr = err
			}
			i++
		}
		return true
	})
	if err != nil {
		return err
	}
	return opErr
}

func (d *darwinTUN) AcceptsBorrowedPackets(dev Device) bool {
	return d == dev
}

func (d *darwinTUN) Configure(ipv4 netip.Prefix, ipv6 netip.Prefix, routes []netip.Prefix) error {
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

func (d *darwinTUN) ConfigureAddresses(ipv4, ipv6 netip.Prefix) error {
	d.routeMu.Lock()
	defer d.routeMu.Unlock()
	if err := runRouteCommand("ifconfig", d.name, "mtu", strconv.Itoa(d.mtu), "up"); err != nil {
		return err
	}
	update := func(family string, current *netip.Prefix, next netip.Prefix) error {
		if *current == next {
			return nil
		}
		if current.IsValid() {
			if err := runRouteCommand("ifconfig", d.name, family, current.Addr().String(), "-alias"); err != nil {
				return err
			}
			*current = netip.Prefix{}
		}
		if next.IsValid() {
			args := []string{d.name, family, next.Addr().String(), "prefixlen", "128", "alias"}
			if next.Addr().Is4() {
				args = []string{d.name, family, next.Addr().String(), next.Addr().String(), "netmask", "255.255.255.255", "alias"}
			}
			if err := runRouteCommand("ifconfig", args...); err != nil {
				return err
			}
			*current = next
		}
		return nil
	}
	return errors.Join(update("inet", &d.v4, ipv4), update("inet6", &d.v6, ipv6))
}

func (d *darwinTUN) ipv6Disabled() bool {
	return ipv6StackUnavailable()
}

func (d *darwinTUN) Close() error {
	return errors.Join(d.SyncNetwork(RoutePlan{PreserveKillSwitch: d.preserveKillSwitch}), d.file.Close())
}
