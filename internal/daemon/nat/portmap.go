package nat

import (
	"context"
	"net"
	"strconv"
	"sync"

	"github.com/huin/goupnp/dcps/internetgateway1"
	"github.com/huin/goupnp/dcps/internetgateway2"
	natpmp "github.com/jackpal/go-nat-pmp"

	"github.com/ackwrap/acktier/pkg/types"
)

const mappingLeaseSec = 3600

// PortMapper manages automatic external port mappings via UPnP IGDv1/v2 and NAT-PMP.
type PortMapper struct {
	mu         sync.RWMutex
	mapped     map[types.TransportProto]string
	generation uint64
}

func NewPortMapper() *PortMapper {
	return &PortMapper{}
}

func (pm *PortMapper) MappedAddrs() (udpAddr, tcpAddr string) {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	return pm.mapped[types.ProtoUDP], pm.mapped[types.ProtoTCP]
}

func (pm *PortMapper) MappedEndpoints() []types.Endpoint {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	var out []types.Endpoint
	for _, proto := range types.PeerTransports() {
		if addr := pm.mapped[proto]; addr != "" {
			out = append(out, types.Endpoint{Proto: proto, Addr: addr})
		}
	}
	return out
}

// Reset drops mappings learned on the prior network, including pending refreshes.
func (pm *PortMapper) Reset() {
	pm.mu.Lock()
	pm.mapped = nil
	pm.generation++
	pm.mu.Unlock()
}

// Refresh attempts UPnP IGDv2, UPnP IGDv1, and NAT-PMP for the active listeners.
func (pm *PortMapper) Refresh(ctx context.Context, localIP net.IP, ports types.TransportPorts) {
	if localIP == nil || len(ports) == 0 {
		return
	}
	pm.mu.RLock()
	generation := pm.generation
	pm.mu.RUnlock()
	mapped := tryUPnP(ctx, localIP.String(), ports)
	if len(mapped) == 0 {
		mapped = tryNATPMP(localIP, ports)
	}
	if len(mapped) > 0 {
		pm.mu.Lock()
		if pm.generation == generation {
			pm.mapped = mapped
		}
		pm.mu.Unlock()
	}
}

type upnpGateway interface {
	GetExternalIPAddressCtx(context.Context) (string, error)
	AddPortMappingCtx(context.Context, string, uint16, string, uint16, string, bool, string, uint32) error
}

func mapUPnPGateway(ctx context.Context, gateway upnpGateway, internalClient string, ports types.TransportPorts) map[types.TransportProto]string {
	ip, err := gateway.GetExternalIPAddressCtx(ctx)
	if err != nil || ip == "" || ip == "0.0.0.0" {
		return nil
	}
	mapped := make(map[types.TransportProto]string)
	for _, proto := range types.PeerTransports() {
		port := ports[proto]
		if port == 0 {
			continue
		}
		network := "TCP"
		if proto.UsesUDP() {
			network = "UDP"
		}
		if gateway.AddPortMappingCtx(ctx, "", port, network, port, internalClient, true, "AckTier-"+string(proto), mappingLeaseSec) == nil {
			mapped[proto] = net.JoinHostPort(ip, strconv.Itoa(int(port)))
		}
	}
	return mapped
}

func tryUPnP(ctx context.Context, internalClient string, ports types.TransportPorts) map[types.TransportProto]string {
	if clients, _, err := internetgateway2.NewWANIPConnection2ClientsCtx(ctx); err == nil {
		for _, c := range clients {
			if mapped := mapUPnPGateway(ctx, c, internalClient, ports); len(mapped) > 0 {
				return mapped
			}
		}
	}
	if clients, _, err := internetgateway1.NewWANIPConnection1ClientsCtx(ctx); err == nil {
		for _, c := range clients {
			if mapped := mapUPnPGateway(ctx, c, internalClient, ports); len(mapped) > 0 {
				return mapped
			}
		}
	}
	return nil
}

func tryNATPMP(localIP net.IP, ports types.TransportPorts) map[types.TransportProto]string {
	ip4 := localIP.To4()
	if ip4 == nil {
		return nil
	}
	// Probe standard SOHO gateway .1 on the same /24 subnet
	gw := net.IPv4(ip4[0], ip4[1], ip4[2], 1)
	client := natpmp.NewClientWithTimeout(gw, 800_000_000) // 800ms timeout
	res, err := client.GetExternalAddress()
	if err != nil {
		return nil
	}
	ext := net.IP(res.ExternalIPAddress[:]).String()
	if ext == "0.0.0.0" {
		return nil
	}
	mapped := make(map[types.TransportProto]string)
	for _, proto := range types.PeerTransports() {
		port := ports[proto]
		if port == 0 {
			continue
		}
		network := "tcp"
		if proto.UsesUDP() {
			network = "udp"
		}
		res, err := client.AddPortMapping(network, int(port), int(port), mappingLeaseSec)
		if err == nil && res.MappedExternalPort > 0 {
			mapped[proto] = net.JoinHostPort(ext, strconv.Itoa(int(res.MappedExternalPort)))
		}
	}
	return mapped
}
