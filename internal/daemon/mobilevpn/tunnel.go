package mobilevpn

import (
	"errors"
	"io"
	"net/netip"
	"slices"
	"sync"

	"github.com/ackwrap/acktier/internal/daemon/tun"
)

var ErrStaleInterface = errors.New("the signed VPN configuration changed")

// Interface is the signed address and route configuration handed to VpnService.
type Interface struct {
	Generation uint64         `json:"generation"`
	IPv4       netip.Prefix   `json:"ipv4,omitzero"`
	IPv6       netip.Prefix   `json:"ipv6,omitzero"`
	Routes     []netip.Prefix `json:"routes"`
}

type tunnel struct {
	mu     sync.Mutex
	ready  *sync.Cond
	config Interface
	file   io.ReadWriteCloser
	closed bool
}

func newTunnel() *tunnel {
	t := &tunnel{}
	t.ready = sync.NewCond(&t.mu)
	return t
}

func (t *tunnel) Name() string { return "acktier-mobile" }
func (t *tunnel) MTU() int     { return tun.DefaultMTU }

func (t *tunnel) Configure(v4, v6 netip.Prefix, routes []netip.Prefix) error {
	var split []netip.Prefix
	for _, route := range routes {
		if route.Bits() > 0 && ((route.Addr().Is4() && v4.IsValid()) ||
			(route.Addr().Is6() && v6.IsValid())) {
			split = append(split, route.Masked())
		}
	}
	slices.SortFunc(split, netip.Prefix.Compare)
	split = slices.Compact(split)
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return io.ErrClosedPipe
	}
	if t.config.IPv4 == v4 && t.config.IPv6 == v6 && slices.Equal(t.config.Routes, split) {
		t.mu.Unlock()
		return nil
	}
	t.config = Interface{t.config.Generation + 1, v4, v6, split}
	old := t.file
	t.file = nil
	t.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	return nil
}

func (t *tunnel) snapshot() (Interface, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.config, t.file != nil
}

func (t *tunnel) attach(generation uint64, file io.ReadWriteCloser) error {
	t.mu.Lock()
	if t.closed || generation != t.config.Generation ||
		(!t.config.IPv4.IsValid() && !t.config.IPv6.IsValid()) {
		t.mu.Unlock()
		_ = file.Close()
		return ErrStaleInterface
	}
	old := t.file
	t.file = file
	t.ready.Signal()
	t.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	return nil
}

func (t *tunnel) ReadPacket(buf []byte) (int, error) {
	for {
		t.mu.Lock()
		for !t.closed && t.file == nil {
			t.ready.Wait()
		}
		if t.closed {
			t.mu.Unlock()
			return 0, io.EOF
		}
		file := t.file
		t.mu.Unlock()

		n, err := file.Read(buf)
		t.mu.Lock()
		current := file == t.file
		if current && (err != nil || n == 0) {
			t.file = nil
			t.mu.Unlock()
			_ = file.Close()
			continue
		}
		t.mu.Unlock()
		if current {
			return n, nil
		}
	}
}

func (t *tunnel) WritePacket(packet []byte) error {
	t.mu.Lock()
	file := t.file
	t.mu.Unlock()
	if file == nil {
		return io.ErrClosedPipe
	}
	n, err := file.Write(packet)
	if err == nil && n != len(packet) {
		return io.ErrShortWrite
	}
	return err
}

func (t *tunnel) Close() error {
	t.mu.Lock()
	t.closed = true
	file := t.file
	t.file = nil
	t.ready.Broadcast()
	t.mu.Unlock()
	if file != nil {
		return file.Close()
	}
	return nil
}
