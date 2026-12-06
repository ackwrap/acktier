package client

import (
	"context"
	"fmt"
	"log"
	"net"

	"github.com/ackwrap/acktier/internal/daemon/engine"
	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/pkg/types"
)

// TransportListeners is the host-owned configuration for direct listeners.
type TransportListeners = types.TransportListeners

// RuntimeConfigUpdate contains settings that can change while a node is running.
type RuntimeConfigUpdate = engine.RuntimeConfigUpdate

// DefaultTransportListeners preserves the standalone node defaults.
func DefaultTransportListeners() TransportListeners {
	const automatic = "0.0.0.0:0"
	return TransportListeners{UDP: automatic, HY2: automatic, AnyTLS: automatic, TCP: automatic}
}

// SetTransportListeners applies a host's desired addresses to a node
// configuration before NewNode. It does not change the legacy DisableUDP
// option: leave that option false to allow HY2 without an ordinary UDP socket.
func (c *NodeConfig) SetTransportListeners(listeners TransportListeners) {
	c.UDPListenAddr, c.HY2ListenAddr = listeners.UDP, listeners.HY2
	c.AnyTLSListenAddr, c.TCPListenAddr = listeners.AnyTLS, listeners.TCP
}

type listenerBinder struct {
	engine       *engine.Engine
	hub          *transport.Hub
	listen       func(string, string) (net.Listener, error)
	listenPacket func(string, string) (net.PacketConn, error)
	streamDial   transport.StreamDialFunc
	hostDial     transport.StreamDialFunc
	customUDP    net.PacketConn
	disableUDP   bool
	applied      *TransportListeners
}

func (b *listenerBinder) apply(desired TransportListeners) {
	var changed []types.TransportProto
	for _, protocol := range [...]types.TransportProto{types.ProtoUDP, types.ProtoTCP, types.ProtoHY2, types.ProtoAnyTLS} {
		if protocol.UsesUDP() && b.disableUDP {
			continue
		}
		addr := desired.Address(protocol)
		if protocol == types.ProtoUDP && b.customUDP != nil {
			// A host-injected socket has its own lifecycle.
			if b.applied == nil {
				b.engine.RegisterUDPConn(b.customUDP)
			}
			continue
		}
		if b.applied == nil || addr != b.applied.Address(protocol) || (addr != "" && !b.hub.HasProto(protocol)) {
			changed = append(changed, protocol)
			b.hub.Remove(protocol)
		}
	}
	// Release all changed ports before binding, including swaps between
	// protocols that share UDP or TCP at the socket layer.
	for _, protocol := range changed {
		addr := desired.Address(protocol)
		if addr == "" {
			continue
		}
		if err := b.bind(protocol, addr); err != nil {
			detail := fmt.Sprintf("%s: %v", addr, err)
			b.hub.SetListenError(protocol, detail)
			log.Printf("[transport] %s listener failed: %s", protocol, detail)
		}
	}
	b.applied = &desired
}

func (b *listenerBinder) bind(protocol types.TransportProto, addr string) error {
	if protocol.UsesUDP() {
		conn, err := b.listenPacket("udp", addr)
		if err != nil {
			return err
		}
		if protocol == types.ProtoUDP {
			b.engine.RegisterUDPConn(conn)
			return nil
		}
		driver, err := transport.NewHY2Driver(conn, b.dialFor(protocol), b.engine.OnTransportPacket)
		if err != nil {
			_ = conn.Close()
			return err
		}
		b.hub.Register(driver)
		return nil
	}

	listener, err := b.listen("tcp", addr)
	if err != nil {
		return err
	}
	if protocol == types.ProtoTCP {
		b.hub.Register(transport.NewTCPDriver(listener, b.dialFor(protocol), b.engine.OnTransportPacket))
		return nil
	}
	driver, err := transport.NewAnyTLSDriver(listener, b.dialFor(protocol), b.engine.OnTransportPacket)
	if err != nil {
		_ = listener.Close()
		return err
	}
	b.hub.Register(driver)
	return nil
}

func (b *listenerBinder) dialFor(protocol types.TransportProto) transport.StreamDialFunc {
	if b.hostDial == nil {
		return b.streamDial
	}
	return peerDialWithProtocol(protocol, b.hostDial)
}

func peerDialWithProtocol(protocol types.TransportProto, dial transport.StreamDialFunc) transport.StreamDialFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			if conn != nil {
				_ = conn.Close()
			}
			return nil, fmt.Errorf("%s dial %s: %w", protocol, address, err)
		}
		return conn, nil
	}
}
