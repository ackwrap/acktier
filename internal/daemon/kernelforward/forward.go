// Package kernelforward implements native Linux gateway forwarding and auto-detection.
package kernelforward

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/pkg/types"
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
	Active() bool
	OwnsReturnRoute(underlay.Route) bool
	Stats() uint64
}
