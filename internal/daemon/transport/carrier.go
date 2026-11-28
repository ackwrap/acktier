package transport

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"time"
)

const (
	// The upstream servers never proxy an arbitrary destination. These
	// public values only select the AckTier framing service; the inner
	// handshake authenticates the peer's NodeKey.
	peerCarrierService   = "peer.acktier.invalid:1"
	peerCarrierAuth      = "acktier-peer-v1"
	meshChannelBindLabel = "acktier-mesh-bind-v1"
)

// channelBoundConn is implemented by encrypted carrier streams that expose an
// RFC 5705 TLS ExportKeyingMaterial channel binding unique to that handshake.
type channelBoundConn interface {
	ChannelBinding() ([32]byte, bool)
}

func exportChannelBinding(state tls.ConnectionState) ([32]byte, bool) {
	var ekm [32]byte
	if !state.HandshakeComplete {
		return ekm, false
	}
	raw, err := state.ExportKeyingMaterial(meshChannelBindLabel, nil, len(ekm))
	if err != nil || len(raw) != len(ekm) {
		return ekm, false
	}
	copy(ekm[:], raw)
	return ekm, true
}

type boundStreamConn struct {
	net.Conn
	ekm    [32]byte
	hasEKM bool
}

func (b *boundStreamConn) ChannelBinding() ([32]byte, bool) {
	return b.ekm, b.hasEKM
}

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
	ekm          [32]byte
	hasEKM       bool
	once         sync.Once
	err          error
}

func (c *carrierStream) ChannelBinding() ([32]byte, bool) {
	return c.ekm, c.hasEKM
}

func (c *carrierStream) underlyingTCPConn() *net.TCPConn {
	tcp, _ := c.socket.(*net.TCPConn)
	return tcp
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
