package engine

import (
	"net/netip"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
)

// Both tables are replaced, never mutated, by applyNetMap.
type kernelIngressPolicy struct {
	routes []netip.Prefix
	peers  map[netip.Addr]*peerRuntime
}

func (c *inboundBatchCache) beginKernel(e *Engine, lease *time.Time) {
	if e.kernelGateway != nil && e.kernelGateway.Active() && !e.exitUpstreamEnabled() {
		c.kernelPolicy = e.kernelPolicy.Load()
		c.kernelLease = lease
	}
}

// Decryption scratch may be overwritten by the next frame. Keep owned TUN
// buffers with writable virtio header space until this receive burst is flushed.
func (c *inboundBatchCache) queueKernelPacket(e *Engine, plain []byte) {
	if c.kernelBatch == nil {
		c.kernelBatch = tunWriteBatchPool.Get().(*tunWriteBatch)
	}
	b := c.kernelBatch
	b.appendOwned(plain)
	if b.count == len(b.packets) {
		c.flushKernel(e)
	}
}

func (c *inboundBatchCache) flushKernel(e *Engine) {
	b := c.kernelBatch
	if b == nil {
		return
	}
	if e.controlUntil.Load() == c.kernelLease && time.Now().Before(*c.kernelLease) &&
		e.kernelPolicy.Load() == c.kernelPolicy && !e.exitUpstreamEnabled() {
		e.kernelGateway.HandlePacketBatch(b.packets[:b.count], protocol.DataHeaderSize)
	}
	clear(b.packets[:b.count])
	b.count = 0
	c.kernelBatch = nil
	tunWriteBatchPool.Put(b)
}
