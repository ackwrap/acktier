//go:build windows

package tun

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const (
	wintunRingCapacity  = 0x800000 // 8 MiB ring buffer
	waitObject0         = 0x00000000
	errorBufferOverflow = 111
	errorNoMoreItems    = 259
)

type windowsTUN struct {
	name string
	mtu  int

	dll                *windows.DLL
	procCloseAdapter   *windows.Proc
	procEndSession     *windows.Proc
	procReceivePacket  *windows.Proc
	procReleaseReceive *windows.Proc
	procAllocateSend   *windows.Proc
	procSendPacket     *windows.Proc

	adapter   uintptr
	session   uintptr
	readEvent syscall.Handle

	closeOnce              sync.Once
	closedCh               chan struct{}
	mu                     sync.RWMutex
	routeMu                sync.Mutex
	luid                   winipcfg.LUID
	routes                 routeSet
	exitGuard              wfpGuardSession
	retiredExitGuard       uintptr
	exitGuardLANs          []windowsExitLAN
	preserveKillSwitch     bool
	persistentKSActive     bool
	persistentKSLANs       []windowsExitLAN
	persistentKSRecovered  bool
	openExitGuardFn        func(uint64, []windowsExitLAN) (wfpGuardSession, error)
	closeExitGuardFn       func(uintptr) error
	probeExitGuardFn       func(wfpGuardSession) error
	exitLANLUIDFn          func(uint32) (winipcfg.LUID, error)
	dnsGuardSession        uintptr
	dnsFallbackActive      bool
	dnsFallbackDirty       bool
	dnsFallbackRecovered   bool
	dnsOwnerID             string
	dnsOwnerRelease        func()
	dnsFallbackGen         uint64
	dnsFallbackAdapters    []string
	openDNSGuard           func(uint64) (uintptr, error)
	closeDNSGuard          func(uintptr) error
	fallbackLockFn         func(func() error) error
	acquireOwnerFn         func(ownerID string) (func(), error)
	ownerAliveFn           func(ownerID string) bool
	listPhysicalAdaptersFn func(tunIface string) ([]string, error)
	listFallbackRulesFn    func(activeAdapters []string) ([]winFallbackRuleInfo, error)
	installFallbackGenFn   func(ownerID string, gen uint64, adapters []string) error
	removeFallbackRulesFn  func(displayNames []string) error
	addRouteFn             func(netip.Prefix, netip.Addr, uint32) error
	deleteRouteFn          func(netip.Prefix, netip.Addr) error
	listRoutesFn           func() ([]winipcfg.MibIPforwardRow2, error)
}

// loadWintun trusts the installation directory containing the running executable.
func loadWintun(executable string) (*windows.DLL, error) {
	if !filepath.IsAbs(executable) {
		return nil, errors.New("Wintun requires an absolute executable path")
	}
	path := filepath.Join(filepath.Dir(executable), "wintun.dll")
	handle, err := windows.LoadLibraryEx(path, 0, windows.LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	if err != nil {
		return nil, &os.PathError{Op: "load", Path: path, Err: err}
	}
	return &windows.DLL{Name: path, Handle: handle}, nil
}

// CreateOSDevice dynamically loads wintun.dll and creates an L3 Wintun adapter on Windows.
func CreateOSDevice(ifName string, mtu int) (Device, error) {
	ifName = interfaceNameOrDefault(ifName)
	if mtu <= 0 {
		mtu = DefaultMTU
	}

	nameUTF16, err := syscall.UTF16PtrFromString(ifName)
	if err != nil {
		return nil, fmt.Errorf("invalid Wintun adapter name: %w", err)
	}
	typeUTF16, _ := syscall.UTF16PtrFromString("AckTier")

	executable, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("locate Wintun installation: %w", err)
	}
	dll, err := loadWintun(executable)
	if err != nil {
		return nil, fmt.Errorf("%w (install trusted wintun.dll next to the executable or run with -tun memory)", err)
	}
	dev := &windowsTUN{name: ifName, mtu: mtu, dll: dll, closedCh: make(chan struct{})}
	ready := false
	defer func() {
		if !ready {
			_ = dev.Close()
		}
	}()

	var procCreateAdapter, procStartSession, procGetReadWaitEvent, procGetAdapterLUID *windows.Proc
	for _, export := range []struct {
		name string
		proc **windows.Proc
	}{
		{"WintunCreateAdapter", &procCreateAdapter},
		{"WintunStartSession", &procStartSession},
		{"WintunGetReadWaitEvent", &procGetReadWaitEvent},
		{"WintunGetAdapterLUID", &procGetAdapterLUID},
		{"WintunCloseAdapter", &dev.procCloseAdapter},
		{"WintunEndSession", &dev.procEndSession},
		{"WintunReceivePacket", &dev.procReceivePacket},
		{"WintunReleaseReceivePacket", &dev.procReleaseReceive},
		{"WintunAllocateSendPacket", &dev.procAllocateSend},
		{"WintunSendPacket", &dev.procSendPacket},
	} {
		proc, err := dll.FindProc(export.name)
		if err != nil {
			return nil, fmt.Errorf("resolve Wintun exports: %w", err)
		}
		*export.proc = proc
	}

	adapter, _, err := procCreateAdapter.Call(
		uintptr(unsafe.Pointer(nameUTF16)),
		uintptr(unsafe.Pointer(typeUTF16)),
		0,
	)
	if adapter == 0 {
		return nil, fmt.Errorf("WintunCreateAdapter failed (Administrator privileges required): %w", err)
	}
	dev.adapter = adapter
	procGetAdapterLUID.Call(adapter, uintptr(unsafe.Pointer(&dev.luid)))

	session, _, err := procStartSession.Call(adapter, wintunRingCapacity)
	if session == 0 {
		return nil, fmt.Errorf("WintunStartSession failed: %w", err)
	}
	dev.session = session

	ev, _, _ := procGetReadWaitEvent.Call(session)
	dev.readEvent = syscall.Handle(ev)
	ready = true
	return dev, nil
}

func (d *windowsTUN) Name() string { return d.name }
func (d *windowsTUN) MTU() int     { return d.mtu }

func (d *windowsTUN) ReadPacket(buf []byte) (int, error) {
	for {
		if n, err := d.TryReadPacket(buf); n != 0 || err != nil {
			return n, err
		}

		// Wait up to 200ms on Wintun kernel event so Close() stays responsive
		_, _ = syscall.WaitForSingleObject(d.readEvent, 200)
	}
}

func (d *windowsTUN) TryReadPacket(buf []byte) (int, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.session == 0 {
		return 0, io.EOF
	}
	var pktSize uint32
	ptr, _, callErr := d.procReceivePacket.Call(d.session, uintptr(unsafe.Pointer(&pktSize)))
	if ptr == 0 {
		if errno, ok := callErr.(syscall.Errno); ok && errno != errorNoMoreItems && errno != 0 {
			return 0, fmt.Errorf("WintunReceivePacket: %w", errno)
		}
		return 0, nil
	}
	n := int(pktSize)
	if n <= len(buf) {
		copy(buf, unsafe.Slice((*byte)(unsafe.Pointer(ptr)), n))
	}
	_, _, _ = d.procReleaseReceive.Call(d.session, ptr)
	if n > len(buf) {
		return 0, errors.New("wintun: packet larger than read buffer")
	}
	return n, nil
}

// TryReadPacketBatch drains up to len(dsts) ready packets from the Wintun ring
// under a single RLock acquisition, eliminating per-packet mutex overhead during bursts.
func (d *windowsTUN) TryReadPacketBatch(dsts [][]byte, sizes []int) (int, error) {
	limit := min(len(dsts), len(sizes))
	if limit == 0 {
		return 0, nil
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.session == 0 {
		return 0, io.EOF
	}
	count := 0
	for count < limit {
		var pktSize uint32
		ptr, _, callErr := d.procReceivePacket.Call(d.session, uintptr(unsafe.Pointer(&pktSize)))
		if ptr == 0 {
			if count == 0 {
				if errno, ok := callErr.(syscall.Errno); ok && errno != errorNoMoreItems && errno != 0 {
					return 0, fmt.Errorf("WintunReceivePacket: %w", errno)
				}
			}
			break
		}
		n := int(pktSize)
		if n <= len(dsts[count]) {
			copy(dsts[count], unsafe.Slice((*byte)(unsafe.Pointer(ptr)), n))
			sizes[count] = n
			count++
		}
		_, _, _ = d.procReleaseReceive.Call(d.session, ptr)
	}
	return count, nil
}

func (d *windowsTUN) WritePacket(pkt []byte) error {
	if len(pkt) == 0 {
		return nil
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.session == 0 {
		return io.ErrClosedPipe
	}
	ptr, _, err := d.procAllocateSend.Call(d.session, uintptr(len(pkt)))
	if ptr == 0 {
		return fmt.Errorf("WintunAllocateSendPacket: %w", err)
	}
	dst := unsafe.Slice((*byte)(unsafe.Pointer(ptr)), len(pkt))
	copy(dst, pkt)
	_, _, _ = d.procSendPacket.Call(d.session, ptr)
	return nil
}

// WritePacketBatch writes a batch of verified IP packets into the Wintun ring
// under a single RLock acquisition, enabling the engine's async RX TUN pipeline on Windows.
func (d *windowsTUN) WritePacketBatch(packets [][]byte, offset int) error {
	if len(packets) == 0 {
		return nil
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.session == 0 {
		return io.ErrClosedPipe
	}
	var firstErr error
	for _, raw := range packets {
		if len(raw) <= offset {
			continue
		}
		pkt := raw[offset:]
		ptr, _, err := d.procAllocateSend.Call(d.session, uintptr(len(pkt)))
		for retries := 0; ptr == 0 && retries < 2 && isBufferOverflowErr(err); retries++ {
			d.mu.RUnlock()
			runtime.Gosched()
			d.mu.RLock()
			if d.session == 0 {
				return io.ErrClosedPipe
			}
			ptr, _, err = d.procAllocateSend.Call(d.session, uintptr(len(pkt)))
		}
		if ptr == 0 {
			if firstErr == nil {
				firstErr = fmt.Errorf("WintunAllocateSendPacket: %w", err)
			}
			continue
		}
		dst := unsafe.Slice((*byte)(unsafe.Pointer(ptr)), len(pkt))
		copy(dst, pkt)
		_, _, _ = d.procSendPacket.Call(d.session, ptr)
	}
	return firstErr
}

func isBufferOverflowErr(err error) bool {
	if errno, ok := err.(syscall.Errno); ok && errno == errorBufferOverflow {
		return true
	}
	return errors.Is(err, windows.ERROR_BUFFER_OVERFLOW)
}

func (d *windowsTUN) AcceptsBorrowedPackets(dev Device) bool {
	return d == dev
}

func (d *windowsTUN) Configure(ipv4 netip.Prefix, ipv6 netip.Prefix, routes []netip.Prefix) error {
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

func (d *windowsTUN) Close() error {
	var cleanupErr error
	d.closeOnce.Do(func() {
		cleanupErr = d.SyncRoutes(nil)
		d.routeMu.Lock()
		cleanupErr = errors.Join(cleanupErr, d.syncExitGuard(RoutePlan{}))
		d.routeMu.Unlock()
		if d.dnsOwnerRelease != nil && !d.dnsFallbackActive && !d.dnsFallbackDirty {
			d.dnsOwnerRelease()
			d.dnsOwnerRelease = nil
		}
		close(d.closedCh)
		d.mu.Lock()
		if d.session != 0 {
			_, _, _ = d.procEndSession.Call(d.session)
			d.session = 0
		}
		if d.adapter != 0 {
			_, _, _ = d.procCloseAdapter.Call(d.adapter)
			d.adapter = 0
		}
		_ = d.dll.Release()
		d.mu.Unlock()
	})
	return cleanupErr
}
