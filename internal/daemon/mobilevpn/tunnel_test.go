package mobilevpn

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/enrollment"
)

func TestTunnelSplitRoutesAndReplacement(t *testing.T) {
	device := newTunnel()
	t.Cleanup(func() { _ = device.Close() })
	local := netip.MustParsePrefix("10.77.77.10/32")
	peer := netip.MustParsePrefix("10.77.77.20/32")
	subnet := netip.MustParsePrefix("192.168.10.0/24")
	routes := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("::/0"),
		netip.MustParsePrefix("fd00::7/128"),
		subnet,
		peer,
		peer,
	}
	if err := device.Configure(local, netip.Prefix{}, routes); err != nil {
		t.Fatal(err)
	}
	first, attached := device.snapshot()
	if attached || !slices.Equal(first.Routes, []netip.Prefix{peer, subnet}) {
		t.Fatalf("initial VPN configuration = %+v, attached = %v", first, attached)
	}
	file, firstPeer := net.Pipe()
	t.Cleanup(func() { _ = firstPeer.Close() })
	if err := device.attach(first.Generation, file); err != nil {
		t.Fatal(err)
	}
	if err := device.Configure(local, netip.Prefix{}, []netip.Prefix{peer, subnet}); err != nil {
		t.Fatal(err)
	}
	if config, up := device.snapshot(); !up || config.Generation != first.Generation {
		t.Fatal("equivalent routes churned the active VPN")
	}
	if err := device.Configure(local, netip.Prefix{}, []netip.Prefix{peer}); err != nil {
		t.Fatal(err)
	}
	_ = firstPeer.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := firstPeer.Write([]byte{1}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("stale interface was not closed: %v", err)
	}
	file, stale := net.Pipe()
	t.Cleanup(func() { _ = stale.Close() })
	if err := device.attach(first.Generation, file); !errors.Is(err, ErrStaleInterface) {
		t.Fatalf("stale VPN attachment: %v", err)
	}
	_ = stale.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := stale.Write([]byte{1}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("rejected interface was not closed: %v", err)
	}

	current, _ := device.snapshot()
	file, packetSource := net.Pipe()
	t.Cleanup(func() { _ = packetSource.Close() })
	if err := device.attach(current.Generation, file); err != nil {
		t.Fatal(err)
	}
	packetRead := make(chan error, 1)
	go func() {
		var buffer [1]byte
		_, err := device.ReadPacket(buffer[:])
		packetRead <- err
	}()
	if err := packetSource.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := packetSource.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-packetRead:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("the VPN packet was not read")
	}
	if err := device.Configure(netip.Prefix{}, netip.Prefix{}, nil); err != nil {
		t.Fatal(err)
	}
	if config, attached := device.snapshot(); attached || config.IPv4.IsValid() || len(config.Routes) > 0 {
		t.Fatalf("revocation left a VPN configuration active: %+v", config)
	}
}

func TestStartRequiresSavedEnrollment(t *testing.T) {
	mobile := New(t.TempDir())
	if err := mobile.Start(t.Context()); !errors.Is(err, enrollment.ErrRequired) {
		t.Fatalf("unenrolled mobile core tried to start: %v", err)
	}
	if status, err := mobile.Status(); err != nil || status.Running || status.Connected {
		t.Fatalf("unenrolled VPN status = %+v: %v", status, err)
	}
	if _, err := os.Stat(mobile.statePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unenrolled start wrote a node identity: %v", err)
	}
}
