//go:build !linux && !darwin && !windows

package netstack

import (
	"context"
	"net/netip"

	"github.com/ackwrap/acktier/internal/daemon/underlay"
)

func probeEcho(context.Context, netip.Addr, []byte, *underlay.Network) bool { return false }
