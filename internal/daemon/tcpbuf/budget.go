// Package tcpbuf bounds gVisor bulk TCP buffer upgrades per stack.
package tcpbuf

import (
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

type reservation struct {
	ep  *tcp.Endpoint
	dir Direction
}

const (
	BulkSize      = 16 << 20
	SampleBytes   = 1 << 20
	MaxDirections = 4
)

type Direction uint8

const (
	ReadDirection Direction = 1 << iota
	WriteDirection
)

// Budget accounts for upgraded directions only. Unupgraded sockets
// keep gVisor's 1 MiB default and 4 MiB autotuning ceiling.
type Budget struct {
	mu    sync.Mutex
	used  int
	grown map[*tcp.Endpoint]Direction
	last  map[reservation]time.Time
}

func (b *Budget) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.used = 0
	clear(b.grown)
	clear(b.last)
}

func (b *Budget) reap(now time.Time) {
	for ep, dirs := range b.grown {
		state := ep.EndpointState()
		switch state {
		case tcp.StateFinWait2, tcp.StateTimeWait, tcp.StateClose, tcp.StateError:
			// Our FIN was acknowledged or the sender was shut down.
			if dirs&WriteDirection != 0 {
				dirs &^= WriteDirection
				b.used--
			}
		}
		switch state {
		case tcp.StateTimeWait, tcp.StateClose, tcp.StateError:
			// A closed transport can still hold data for the application.
			if dirs&ReadDirection != 0 {
				queued, err := ep.GetSockOptInt(tcpip.ReceiveQueueSizeOption)
				if err == nil && queued == 0 {
					dirs &^= ReadDirection
					b.used--
				}
			}
		}
		for _, dir := range []Direction{ReadDirection, WriteDirection} {
			key := reservation{ep, dir}
			if dirs&dir == 0 {
				delete(b.last, key)
				continue
			}
			// Reassign capacity only under pressure. Reducing the threshold
			// doesn't discard bytes already queued by the transport.
			if now.Sub(b.last[key]) < 30*time.Second {
				continue
			}
			if dir == ReadDirection {
				queued, err := ep.GetSockOptInt(tcpip.ReceiveQueueSizeOption)
				if err != nil || queued != 0 {
					continue
				}
				ep.SocketOptions().SetReceiveBufferSize(tcp.MaxBufferSize, true)
			} else {
				ep.SocketOptions().SetSendBufferSize(tcp.MaxBufferSize, true)
			}
			b.used--
			dirs &^= dir
			delete(b.last, key)
		}
		if dirs == 0 {
			delete(b.grown, ep)
		} else {
			b.grown[ep] = dirs
		}
	}
}

func (b *Budget) Grow(ep *tcp.Endpoint, dir Direction, closed <-chan struct{}) bool {
	opts := ep.SocketOptions()
	size, grow := opts.GetReceiveBufferSize, opts.SetReceiveBufferSize
	if dir == WriteDirection {
		size, grow = opts.GetSendBufferSize, opts.SetSendBufferSize
	}
	if size() < tcp.MaxBufferSize {
		return false
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	select {
	case <-closed:
		return false
	default:
	}
	now := time.Now()
	if b.grown[ep]&dir != 0 {
		b.last[reservation{ep, dir}] = now
		return true
	}
	switch ep.EndpointState() {
	case tcp.StateEstablished:
	case tcp.StateCloseWait:
		if dir == ReadDirection {
			return false
		}
	case tcp.StateFinWait1, tcp.StateFinWait2:
		if dir == WriteDirection {
			return false
		}
	default:
		return false
	}
	if b.used == MaxDirections {
		b.reap(now)
		if b.used == MaxDirections {
			return false
		}
	}
	// Window scaling is negotiated against the 4 MiB ceiling. The resulting
	// shift of 7 can represent almost 8 MiB of payload for this 16 MiB
	// receive buffer (gVisor uses half for packet overhead).
	grow(BulkSize, true)
	if b.grown == nil {
		b.grown = make(map[*tcp.Endpoint]Direction)
		b.last = make(map[reservation]time.Time)
	}
	b.last[reservation{ep, dir}] = now
	b.grown[ep] |= dir
	b.used++
	return true
}

type Conn struct {
	*gonet.TCPConn
	budget *Budget
	ep     *tcp.Endpoint
	closed <-chan struct{}
	rx, tx atomic.Uint64
}

func (b *Budget) Wrap(c *gonet.TCPConn, ep *tcp.Endpoint, closed <-chan struct{}) *Conn {
	return &Conn{TCPConn: c, budget: b, ep: ep, closed: closed}
}

func (c *Conn) sample(counter *atomic.Uint64, n int, dir Direction) {
	if n <= 0 {
		return
	}
	total := counter.Add(uint64(n))
	if total/SampleBytes != (total-uint64(n))/SampleBytes {
		c.budget.Grow(c.ep, dir, c.closed)
	}
}

func (c *Conn) Read(p []byte) (int, error) {
	n, err := c.TCPConn.Read(p)
	c.sample(&c.rx, n, ReadDirection)
	return n, err
}

func (c *Conn) Write(p []byte) (int, error) {
	n, err := c.TCPConn.Write(p)
	c.sample(&c.tx, n, WriteDirection)
	return n, err
}
