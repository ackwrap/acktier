package kernelforward

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/tun"
)

type recordingEgress struct {
	tun.Device
	received []byte
}

// Run in an isolated netns with ACKTIER_TEST_LINUX_NETNS=1. Measures TUN
// injection only, including copying borrowed decryption output for batch writes.
func BenchmarkLinuxKernelIngress(b *testing.B) {
	if os.Getenv("ACKTIER_TEST_LINUX_NETNS") != "1" {
		b.Skip("requires an isolated Linux network namespace")
	}
	dev, err := tun.CreateOSDevice("bench-ingress", 1280)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = dev.Close() })
	if err := command("", "ip", "link", "set", "dev", dev.Name(), "up"); err != nil {
		b.Fatal(err)
	}
	const count, offset = 32, 20
	src, dst := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.1")
	for _, payloadSize := range []int{1200, 0} {
		var plain, padded [count][]byte
		for i := range plain {
			ack := uint32(1)
			if payloadSize == 0 {
				ack += uint32(i * 1200)
			}
			plain[i] = pktutil.BuildTCPPacket(src, dst, 12345, 443, uint32(1+i*payloadSize), ack, 0x10, 65535, make([]byte, payloadSize))
			padded[i] = make([]byte, offset+len(plain[i]))
		}
		for _, mode := range []string{"single", "batch"} {
			b.Run(fmt.Sprintf("payload%d/%s", payloadSize, mode), func(b *testing.B) {
				f := &forwarder{dev: dev, active: true}
				b.SetBytes(int64(count * len(plain[0])))
				b.ReportAllocs()
				for b.Loop() {
					if mode == "single" {
						for _, p := range plain {
							f.HandlePacket(p)
						}
					} else {
						for i, p := range plain {
							copy(padded[i][offset:], p)
						}
						f.HandlePacketBatch(padded[:], offset)
					}
				}
				if f.Stats() != uint64(b.N)*count {
					b.Fatalf("accepted %d of %d packets", f.Stats(), b.N*count)
				}
			})
		}
	}
}

func (d *recordingEgress) WritePacket(p []byte) error {
	d.received = append(d.received, p[1])
	return nil
}

type failingBatchEgress struct {
	*recordingEgress
}

func (d *failingBatchEgress) WritePacketBatch(p [][]byte, offset int) error {
	_ = d.WritePacket(p[0][offset:])
	return errors.New("partial write")
}

func TestKernelIngressBatchFilterAndPartialWrite(t *testing.T) {
	const offset = 20
	makeBatch := func() [][]byte {
		var packets [][]byte
		for i, header := range []byte{0x45, 0x46, 0x45} {
			p := make([]byte, offset+24)
			p[offset], p[offset+1] = header, byte(i+1)
			packets = append(packets, p)
		}
		return append(packets, []byte{1})
	}
	d := &recordingEgress{}
	f := &forwarder{dev: d, active: true}
	f.HandlePacketBatch(makeBatch(), offset)
	if !slices.Equal(d.received, []byte{1, 3}) || f.Stats() != 2 {
		t.Fatalf("fallback wrote %v, stats=%d", d.received, f.Stats())
	}
	d.received = nil
	f.dev = &failingBatchEgress{d}
	f.HandlePacketBatch(makeBatch(), offset)
	if !slices.Equal(d.received, []byte{1}) {
		t.Fatalf("partial write replayed: %v", d.received)
	}
	f.active = false
	f.HandlePacketBatch(makeBatch(), offset)
	if !slices.Equal(d.received, []byte{1}) {
		t.Fatal("inactive gateway wrote a batch")
	}
}
