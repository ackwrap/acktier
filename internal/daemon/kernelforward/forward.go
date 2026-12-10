// Package kernelforward implements native Linux gateway forwarding and auto-detection.
package kernelforward

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"

	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	maxReplyBurstPackets = 64
	maxReplyBurstBytes   = 128 << 10
	smallReplyBufSize    = 2048
)

// Mode selects how an Exit Node or Subnet Router forwards approved L3 traffic.
type Mode string

const (
	ModeUserspace Mode = "userspace"
	ModeAuto      Mode = "auto"
	ModeKernel    Mode = "kernel"
)

// ParseMode validates an exit-forwarding mode string (empty defaults to ModeUserspace).
func ParseMode(raw string) (Mode, error) {
	switch m := Mode(strings.ToLower(strings.TrimSpace(raw))); m {
	case "":
		return ModeUserspace, nil
	case ModeUserspace, ModeAuto, ModeKernel:
		return m, nil
	default:
		return "", fmt.Errorf("invalid exit forwarding mode %q: expected auto, userspace, or kernel", raw)
	}
}

type Forwarder interface {
	Sync(routes []netip.Prefix, rules []types.FilterRule, protected netip.Addr, overlay types.Overlay) error
	HandlePacket([]byte) bool
	// HandlePacketBatch consumes the IP packets synchronously. Each packet
	// starts at offset, with writable TUN header space before it.
	HandlePacketBatch(packets [][]byte, offset int)
	Active() bool
	OwnsReturnRoute(underlay.Route) bool
	Stats() uint64
}

// ReadReplyBursts blocks for the first egress reply packet and then drains any
// additional immediately available packets into a single burst callback so the
// engine can batch-encrypt and flush them as one transport write.
func ReadReplyBursts(dev tun.Device, deliverBatch func([][]byte)) {
	ready, _ := dev.(tun.ReadyReader)
	batchReady, _ := dev.(tun.BatchReadyReader)
	smallRead := dev.MTU() <= smallReplyBufSize-64

	if smallRead {
		var bufs [maxReplyBurstPackets][smallReplyBufSize]byte
		var dsts [maxReplyBurstPackets][]byte
		var sizes [maxReplyBurstPackets]int
		var out [maxReplyBurstPackets][]byte
		for i := range dsts {
			dsts[i] = bufs[i][:]
		}
		for {
			n, err := dev.ReadPacket(bufs[0][:])
			if err != nil {
				return
			}
			count := 1
			out[0] = bufs[0][:n]
			totalBytes := n
			if batchReady != nil {
				extra, _ := batchReady.TryReadPacketBatch(dsts[1:], sizes[1:])
				for i := 0; i < extra; i++ {
					sz := sizes[1+i]
					out[count] = bufs[1+i][:sz]
					count++
				}
			} else if ready != nil {
				for count < maxReplyBurstPackets && totalBytes < maxReplyBurstBytes {
					m, rErr := ready.TryReadPacket(bufs[count][:])
					if rErr != nil {
						if errors.Is(rErr, io.EOF) {
							break
						}
						break
					}
					if m == 0 {
						break
					}
					out[count] = bufs[count][:m]
					totalBytes += m
					count++
				}
			}
			if deliverBatch != nil {
				deliverBatch(out[:count])
			}
			clear(out[:count])
		}
	}

	buf := make([]byte, 65535)
	var out [maxReplyBurstPackets][]byte
	for {
		n, err := dev.ReadPacket(buf)
		if err != nil {
			return
		}
		if ready == nil {
			if deliverBatch != nil {
				out[0] = buf[:n]
				deliverBatch(out[:1])
				out[0] = nil
			}
			continue
		}
		count := 1
		totalBytes := n
		first := make([]byte, n)
		copy(first, buf[:n])
		out[0] = first
		for count < maxReplyBurstPackets && totalBytes < maxReplyBurstBytes {
			m, rErr := ready.TryReadPacket(buf)
			if rErr != nil || m == 0 {
				break
			}
			cp := make([]byte, m)
			copy(cp, buf[:m])
			out[count] = cp
			totalBytes += m
			count++
		}
		if deliverBatch != nil {
			deliverBatch(out[:count])
		}
		clear(out[:count])
	}
}
