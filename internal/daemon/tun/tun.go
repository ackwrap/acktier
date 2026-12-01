package tun

import (
	"errors"
	"io"
	"net/netip"
	"sync"
)

const (
	// MinPathMTU is the universal IPv6-safe baseline MTU used before PMTUD
	// verifies a wider path or when forwarding over multi-hop mesh UDP.
	MinPathMTU = 1280
	// DefaultMTU fits within a 1500-byte IPv6/UDP packet after AEAD and
	// authenticated multi-hop mesh wrapping. Larger configured TUN MTUs
	// (e.g. 1400) automatically use per-endpoint PMTUD to probe safely.
	DefaultMTU = 1280
)

// DefaultInterfaceName is the default system TUN name on Linux and Windows.
const DefaultInterfaceName = "acktier"

// DNSGuardDegradedError reports that the primary exit DNS guard failed, while a
// verified fallback firewall guard is actively blocking outbound DNS/DoT on all
// physical interfaces. AllowsUnderlayDNS indicates whether AckTier's own
// underlay bootstrap DNS lookups remain permitted under the fallback guard.
type DNSGuardDegradedError struct {
	Cause             error
	AllowsUnderlayDNS bool
}

func (e *DNSGuardDegradedError) Error() string {
	if e == nil || e.Cause == nil {
		return "exit DNS guard degraded to fallback firewall"
	}
	return e.Cause.Error()
}

func (e *DNSGuardDegradedError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// IsDegradedDNSGuardOnly reports whether err is non-nil and consists solely of
// DNSGuardDegradedError(s) with no hard errors. allowsUnderlayDNS is true only
// if every degraded error permits AckTier's own underlay DNS resolution.
func IsDegradedDNSGuardOnly(err error) (degraded bool, allowsUnderlayDNS bool) {
	if err == nil {
		return false, false
	}
	allows := true
	seen := false
	var walk func(error) bool
	walk = func(e error) bool {
		if e == nil {
			return true
		}
		var dg *DNSGuardDegradedError
		if errors.As(e, &dg) {
			// Check if e itself is a multi-error wrapper containing other non-degraded errors.
			if u, ok := e.(interface{ Unwrap() []error }); ok {
				for _, sub := range u.Unwrap() {
					if !walk(sub) {
						return false
					}
				}
				return true
			}
			seen = true
			if !dg.AllowsUnderlayDNS {
				allows = false
			}
			return true
		}
		if u, ok := e.(interface{ Unwrap() []error }); ok {
			for _, sub := range u.Unwrap() {
				if !walk(sub) {
					return false
				}
			}
			return true
		}
		return false
	}
	if !walk(err) || !seen {
		return false, false
	}
	return true, allows
}

func interfaceNameOrDefault(name string) string {
	if name == "" {
		return DefaultInterfaceName
	}
	return name
}

// Device abstracts an OS virtual network interface (Wintun, Linux /dev/net/tun, macOS utun) or in-memory test NIC.
type Device interface {
	Name() string
	MTU() int
	ReadPacket(buf []byte) (int, error)
	WritePacket(pkt []byte) error
	Configure(ipv4 netip.Prefix, ipv6 netip.Prefix, routes []netip.Prefix) error
	Close() error
}

// ReadyReader optionally lets the engine drain packets queued after a blocking
// ReadPacket. TryReadPacket returns (0, nil) when no packet is ready.
type ReadyReader interface {
	TryReadPacket(buf []byte) (int, error)
}

// BatchReadyReader optionally drains up to len(dsts) already-queued packets in
// a single lock acquisition, recording each packet's length in sizes.
type BatchReadyReader interface {
	TryReadPacketBatch(dsts [][]byte, sizes []int) (int, error)
}

// PacketBatchWriter consumes borrowed, verified IP packets before returning.
// Each packet starts at offset; the writer can use its preceding bytes and
// modify the packet during coalescing.
type PacketBatchWriter interface {
	WritePacketBatch(packets [][]byte, offset int) error
}

// AcceptsBorrowedPackets reports whether dev.WritePacket consumes or copies
// its input before returning. Passing dev to the optional method lets an
// embedded device distinguish itself from a wrapper overriding WritePacket.
func AcceptsBorrowedPackets(dev Device) bool {
	receiver, ok := dev.(interface{ AcceptsBorrowedPackets(Device) bool })
	return ok && receiver.AcceptsBorrowedPackets(dev)
}

// ExtractDstIP extracts the destination IPv4 or IPv6 address from a raw L3 IP packet.
func ExtractDstIP(pkt []byte) (netip.Addr, bool) {
	if len(pkt) < 20 {
		return netip.Addr{}, false
	}
	version := pkt[0] >> 4
	switch version {
	case 4:
		var dst [4]byte
		copy(dst[:], pkt[16:20])
		return netip.AddrFrom4(dst), true
	case 6:
		if len(pkt) < 40 {
			return netip.Addr{}, false
		}
		var dst [16]byte
		copy(dst[:], pkt[24:40])
		return netip.AddrFrom16(dst), true
	default:
		return netip.Addr{}, false
	}
}

// ExtractSrcIP extracts the source IPv4 or IPv6 address from a raw L3 IP packet.
func ExtractSrcIP(pkt []byte) (netip.Addr, bool) {
	if len(pkt) < 20 {
		return netip.Addr{}, false
	}
	version := pkt[0] >> 4
	switch version {
	case 4:
		var src [4]byte
		copy(src[:], pkt[12:16])
		return netip.AddrFrom4(src), true
	case 6:
		if len(pkt) < 40 {
			return netip.Addr{}, false
		}
		var src [16]byte
		copy(src[:], pkt[8:24])
		return netip.AddrFrom16(src), true
	default:
		return netip.Addr{}, false
	}
}

// MemoryDevice implements Device entirely in memory for unprivileged testing and userspace netstack bridging.
type MemoryDevice struct {
	name       string
	mtu        int
	txToEngine chan []byte // OS/App -> Engine (ReadPacket reads from here)
	rxFromNet  chan []byte // Engine -> OS/App (WritePacket writes to here)

	mu        sync.RWMutex
	ipv4      netip.Prefix
	ipv6      netip.Prefix
	routes    []netip.Prefix
	closed    bool
	closeOnce sync.Once
	doneCh    chan struct{}
}

func NewMemoryDevice(name string, mtu int) *MemoryDevice {
	if mtu <= 0 {
		mtu = DefaultMTU
	}
	return &MemoryDevice{
		name:       name,
		mtu:        mtu,
		txToEngine: make(chan []byte, 4096),
		rxFromNet:  make(chan []byte, 4096),
		doneCh:     make(chan struct{}),
	}
}

func (m *MemoryDevice) Name() string { return m.name }
func (m *MemoryDevice) MTU() int     { return m.mtu }

func (m *MemoryDevice) Configure(ipv4 netip.Prefix, ipv6 netip.Prefix, routes []netip.Prefix) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ipv4 = ipv4
	m.ipv6 = ipv6
	m.routes = append([]netip.Prefix(nil), routes...)
	return nil
}

func (m *MemoryDevice) ReadPacket(buf []byte) (int, error) {
	select {
	case <-m.doneCh:
		return 0, io.EOF
	case pkt := <-m.txToEngine:
		return copyMemoryPacket(buf, pkt)
	}
}

func (m *MemoryDevice) TryReadPacket(buf []byte) (int, error) {
	select {
	case <-m.doneCh:
		return 0, io.EOF
	case pkt := <-m.txToEngine:
		return copyMemoryPacket(buf, pkt)
	default:
		return 0, nil
	}
}

func copyMemoryPacket(buf, pkt []byte) (int, error) {
	if len(pkt) > len(buf) {
		return 0, errors.New("tun: buffer too small")
	}
	return copy(buf, pkt), nil
}

func (m *MemoryDevice) WritePacket(pkt []byte) error {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case <-m.doneCh:
		return io.ErrClosedPipe
	case m.rxFromNet <- cp:
		return nil
	default:
		return nil
	}
}

func (m *MemoryDevice) AcceptsBorrowedPackets(dev Device) bool {
	return m == dev
}

// InjectOutbound injects a simulated application L3 packet into the local virtual NIC (to be encrypted and sent).
func (m *MemoryDevice) InjectOutbound(pkt []byte) error {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case <-m.doneCh:
		return io.ErrClosedPipe
	case m.txToEngine <- cp:
		return nil
	}
}

// ReceiveInbound returns the channel of decrypted L3 packets delivered to this local virtual NIC.
func (m *MemoryDevice) ReceiveInbound() <-chan []byte {
	return m.rxFromNet
}

func (m *MemoryDevice) Close() error {
	m.closeOnce.Do(func() {
		close(m.doneCh)
	})
	return nil
}
