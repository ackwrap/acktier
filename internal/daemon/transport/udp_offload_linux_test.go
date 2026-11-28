//go:build linux

package transport

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
	"unsafe"

	"github.com/ackwrap/acktier/pkg/types"
	"golang.org/x/sys/unix"
)

func TestLinuxUDPGROCoalescedDatagramBoundaries(t *testing.T) {
	var oob [unix.SizeofCmsghdr + 8]byte
	h := unix.Cmsghdr{Level: unix.IPPROTO_UDP, Type: unix.UDP_GRO}
	h.SetLen(unix.CmsgLen(4))
	copy(oob[:], unsafe.Slice((*byte)(unsafe.Pointer(&h)), unix.SizeofCmsghdr))
	binary.NativeEndian.PutUint32(oob[unix.CmsgLen(0):], 3)

	var received [][]byte
	addr := netip.MustParseAddrPort("192.0.2.2:1234")
	driver := UDPDriver{onRecv: func(pkt []byte, ep types.Endpoint) {
		if cap(pkt) != len(pkt) || ep.Proto != types.ProtoUDP || ep.Addr != addr.String() {
			t.Fatalf("unexpected borrowed datagram cap=%d, len=%d, endpoint=%v", cap(pkt), len(pkt), ep)
		}
		received = append(received, bytes.Clone(pkt))
	}}
	cache := make(map[netip.AddrPort]string)
	var burst udpReceiveBurst
	control := oob[:unix.CmsgSpace(4)]
	driver.deliverUDPMessage(cache, addr, []byte("abcDEF!"), control, unix.MSG_CTRUNC, true, &burst)
	if len(received) != 0 {
		t.Fatal("truncated control could deliver an aggregate as one datagram")
	}
	driver.deliverUDPMessage(cache, addr, []byte("abcDEF!"), control, 0, true, &burst)
	want := [][]byte{[]byte("abc"), []byte("DEF"), []byte("!")}
	if len(received) != len(want) {
		t.Fatalf("delivered %d datagrams, want %d", len(received), len(want))
	}
	for i, pkt := range want {
		if !bytes.Equal(received[i], pkt) {
			t.Fatalf("datagram %d: got %q, want %q", i, received[i], pkt)
		}
	}
}

func TestLinuxUDPBurstKeepsSourceBoundaries(t *testing.T) {
	first := netip.MustParseAddrPort("192.0.2.2:1234")
	second := netip.MustParseAddrPort("192.0.2.2:1235")
	var got []string
	driver := UDPDriver{
		onRecv: func(pkt []byte, ep types.Endpoint) {
			got = append(got, ep.Addr+" "+string(pkt))
		},
		onBatch: func(pkts [][]byte, ep types.Endpoint, connID uint64) {
			if len(pkts) != 2 || connID != 0 {
				t.Fatalf("unexpected receive batch: %v connection %d", pkts, connID)
			}
			for _, pkt := range pkts {
				got = append(got, ep.Addr+" "+string(pkt))
			}
		},
	}
	cache := make(map[netip.AddrPort]string)
	var burst udpReceiveBurst
	driver.deliverUDPMessage(cache, first, []byte("one"), nil, 0, false, &burst)
	driver.deliverUDPMessage(cache, first, []byte("two"), nil, 0, false, &burst)
	driver.deliverUDPMessage(cache, second, []byte("three"), nil, 0, false, &burst)
	burst.deliver(&driver)
	want := []string{first.String() + " one", first.String() + " two", second.String() + " three"}
	if !slices.Equal(got, want) {
		t.Fatalf("delivered %v, want %v", got, want)
	}
}
