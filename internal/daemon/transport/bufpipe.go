package transport

import (
	"io"
	"net"
	"os"
	"sync"
	"time"
)

type bufPipeAddr struct{}

func (bufPipeAddr) Network() string { return "pipe" }
func (bufPipeAddr) String() string  { return "pipe" }

type simplexRing struct {
	mu       sync.Mutex
	cond     *sync.Cond
	buf      []byte
	capacity int
	head     int
	size     int
	wrClosed bool
	rdClosed bool
	rdDead   time.Time
	wrDead   time.Time
	rdTimer  *time.Timer
	wrTimer  *time.Timer
}

func newSimplexRing(capacity int) *simplexRing {
	r := &simplexRing{capacity: capacity}
	r.cond = sync.NewCond(&r.mu)
	return r
}

func (r *simplexRing) read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for {
		if r.rdClosed {
			return 0, io.ErrClosedPipe
		}
		if r.wrClosed && r.size == 0 {
			return 0, io.EOF
		}
		if !r.rdDead.IsZero() && !time.Now().Before(r.rdDead) {
			return 0, os.ErrDeadlineExceeded
		}
		if r.size != 0 {
			break
		}
		r.cond.Wait()
	}
	n := min(len(p), r.size)
	first := min(n, len(r.buf)-r.head)
	copy(p[:first], r.buf[r.head:r.head+first])
	if first < n {
		copy(p[first:n], r.buf[:n-first])
	}
	r.head = (r.head + n) % len(r.buf)
	wasFull := r.size == r.capacity
	r.size -= n
	if r.wrClosed && r.size == 0 {
		r.buf = nil
	}
	if wasFull {
		r.cond.Broadcast()
	}
	return n, nil
}

func (r *simplexRing) write(p []byte) (int, error) {
	total := 0
	r.mu.Lock()
	defer r.mu.Unlock()
	for len(p) > 0 {
		for {
			if r.wrClosed || r.rdClosed {
				return total, io.ErrClosedPipe
			}
			if !r.wrDead.IsZero() && !time.Now().Before(r.wrDead) {
				return total, os.ErrDeadlineExceeded
			}
			if r.size < r.capacity {
				break
			}
			r.cond.Wait()
		}
		n := min(len(p), r.capacity-r.size)
		r.grow(r.size + n)
		tail := (r.head + r.size) % len(r.buf)
		first := min(n, len(r.buf)-tail)
		copy(r.buf[tail:tail+first], p[:first])
		if first < n {
			copy(r.buf[:n-first], p[first:n])
		}
		wasEmpty := r.size == 0
		r.size += n
		p = p[n:]
		total += n
		if wasEmpty || len(p) == 0 {
			r.cond.Broadcast()
		}
	}
	return total, nil
}

// grow is called under mu. Allocate only for the data actually queued by a stream.
func (r *simplexRing) grow(needed int) {
	if needed <= len(r.buf) {
		return
	}
	buf := make([]byte, min(r.capacity, max(4<<10, 2*len(r.buf), needed)))
	first := min(r.size, len(r.buf)-r.head)
	copy(buf, r.buf[r.head:r.head+first])
	copy(buf[first:], r.buf[:r.size-first])
	r.buf = buf
	r.head = 0
}

func (r *simplexRing) setReadDeadline(t time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.rdClosed {
		return io.ErrClosedPipe
	}
	r.rdDead = t
	r.rdTimer = r.armDeadline(r.rdTimer, t)
	return nil
}

func (r *simplexRing) setWriteDeadline(t time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.wrClosed || r.rdClosed {
		return io.ErrClosedPipe
	}
	r.wrDead = t
	r.wrTimer = r.armDeadline(r.wrTimer, t)
	return nil
}

// armDeadline runs under mu. A timer must acquire the same lock as Wait's
// predicate, or it can broadcast before the blocked reader or writer is waiting.
func (r *simplexRing) armDeadline(timer *time.Timer, deadline time.Time) *time.Timer {
	if timer != nil {
		timer.Stop()
	}
	if deadline.IsZero() {
		return nil
	}
	delay := time.Until(deadline)
	if delay <= 0 {
		r.cond.Broadcast()
		return nil
	}
	return time.AfterFunc(delay, func() {
		r.mu.Lock()
		r.cond.Broadcast()
		r.mu.Unlock()
	})
}

func (r *simplexRing) closeRead() {
	r.mu.Lock()
	r.rdClosed = true
	r.buf = nil
	r.head, r.size = 0, 0
	if r.rdTimer != nil {
		r.rdTimer.Stop()
	}
	if r.wrTimer != nil {
		r.wrTimer.Stop()
	}
	r.cond.Broadcast()
	r.mu.Unlock()
}

func (r *simplexRing) closeWrite() {
	r.mu.Lock()
	r.wrClosed = true
	if r.size == 0 {
		r.buf = nil
	}
	if r.wrTimer != nil {
		r.wrTimer.Stop()
	}
	r.cond.Broadcast()
	r.mu.Unlock()
}

type bufferedPipeConn struct {
	rx *simplexRing
	tx *simplexRing
}

// newBufferedConnPair creates an in-memory full-duplex net.Conn pair with `capacity` bytes buffered per direction.
func newBufferedConnPair(capacity int) (net.Conn, net.Conn) {
	ab := newSimplexRing(capacity)
	ba := newSimplexRing(capacity)
	return &bufferedPipeConn{rx: ba, tx: ab}, &bufferedPipeConn{rx: ab, tx: ba}
}

func (c *bufferedPipeConn) Read(b []byte) (int, error)  { return c.rx.read(b) }
func (c *bufferedPipeConn) Write(b []byte) (int, error) { return c.tx.write(b) }
func (c *bufferedPipeConn) LocalAddr() net.Addr         { return bufPipeAddr{} }
func (c *bufferedPipeConn) RemoteAddr() net.Addr        { return bufPipeAddr{} }

func (c *bufferedPipeConn) Close() error {
	c.rx.closeRead()
	c.tx.closeWrite()
	return nil
}

func (c *bufferedPipeConn) SetDeadline(t time.Time) error {
	if err := c.rx.setReadDeadline(t); err != nil {
		return err
	}
	return c.tx.setWriteDeadline(t)
}

func (c *bufferedPipeConn) SetReadDeadline(t time.Time) error {
	return c.rx.setReadDeadline(t)
}

func (c *bufferedPipeConn) SetWriteDeadline(t time.Time) error {
	return c.tx.setWriteDeadline(t)
}
