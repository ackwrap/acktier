//go:build !linux && !windows

package transport

import (
	"net"
	"sync"
	"time"
)

type tcpWriteBufferBudget struct{}
type tcpWriteBuffer struct{}

func (*tcpWriteBuffer) init(net.Conn, *tcpWriteBufferBudget) {}
func (*tcpWriteBuffer) sample(time.Time)                     {}
func (*tcpWriteBuffer) sampleTx(time.Time, int)              {}
func (*tcpWriteBuffer) sampleRx(time.Time, int)              {}
func (*tcpWriteBuffer) reuseStatus(time.Time) (bool, bool)   { return true, false }
func (*tcpWriteBuffer) stalled(time.Time) bool               { return false }
func (*tcpWriteBuffer) release(*sync.Mutex)                  {}

func (*TCPDriver) trimIdleWriteBuffers(time.Time) {}
