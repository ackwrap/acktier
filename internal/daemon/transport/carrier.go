package transport

import (
	"context"
	"net"
	"sync"
	"time"
)

const (
	// The upstream servers never proxy an arbitrary destination. These
	// public values only select the AckTier framing service; the inner
	// handshake authenticates the peer's NodeKey.
	peerCarrierService = "peer.acktier.invalid:1"
	peerCarrierAuth    = "acktier-peer-v1"
)

func streamDialer(dial StreamDialFunc) StreamDialFunc {
	if dial != nil {
		return dial
	}
	return (&net.Dialer{}).DialContext
}

// carrierStream owns the outer connection or session that carries this stream.
type carrierStream struct {
	net.Conn
	closeSession func() error
	socket       net.Conn // AnyTLS stream deadlines do not interrupt an ongoing socket write.
	once         sync.Once
	err          error
}

func (c *carrierStream) SetWriteDeadline(t time.Time) error {
	if c.socket != nil {
		return c.socket.SetWriteDeadline(t)
	}
	return c.Conn.SetWriteDeadline(t)
}

func (c *carrierStream) Close() error {
	c.once.Do(func() { c.err = c.closeSession() })
	return c.err
}

func preferContextError(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	return err
}
