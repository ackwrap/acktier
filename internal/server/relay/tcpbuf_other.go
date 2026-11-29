//go:build !linux && !windows

package relay

import (
	"net"
	"time"
)

type relayTCPBufBudget struct{}
type relayTCPBuffer struct{}

func (*relayTCPBuffer) init(net.Conn, *relayTCPBufBudget) {}
func (*relayTCPBuffer) sampleTx(time.Time, int)           {}
func (*relayTCPBuffer) sampleRx(time.Time, int)           {}
func (*relayTCPBuffer) release()                          {}
