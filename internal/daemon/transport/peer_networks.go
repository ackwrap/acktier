package transport

import (
	"maps"
	"net"
	"net/netip"
	"strings"

	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/pkg/types"
)

// Keep ordinary host LANs, including OpenWrt's br-lan. Docker user-defined
// bridges default to br-<12 hex digits>, not every interface starting in br-.
func peerLANInterface(name, overlay string, flags net.Flags) bool {
	if name == overlay || flags&net.FlagUp == 0 || flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
		return false
	}
	n := strings.ToLower(name)
	for _, prefix := range []string{"docker", "veth", "cni", "flannel", "virbr", "podman", "kube-", "tailscale", "wg", "utun", "tun", "tap"} {
		if strings.HasPrefix(n, prefix) {
			return false
		}
	}
	id, bridge := strings.CutPrefix(n, "br-")
	return !bridge || len(id) != 12 || strings.Trim(id, "0123456789abcdef") != ""
}

type peerNetworks struct {
	self          map[netip.Addr]bool
	physical      *underlay.Network
	lanInterfaces map[int]bool
	// Longest connected prefix wins; an excluded interface wins a tie.
	connected map[netip.Prefix]bool
}

func localPeerNetworks(overlay string, physical *underlay.Network) *peerNetworks {
	p := &peerNetworks{self: make(map[netip.Addr]bool), connected: make(map[netip.Prefix]bool),
		physical: physical, lanInterfaces: make(map[int]bool)}
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		eligible := peerLANInterface(iface.Name, overlay, iface.Flags)
		p.lanInterfaces[iface.Index] = eligible
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			n, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(n.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			p.self[ip] = true
			ones, bits := n.Mask.Size()
			if ones <= 0 || bits != ip.BitLen() {
				continue
			}
			prefix := netip.PrefixFrom(ip, ones).Masked()
			prev, exists := p.connected[prefix]
			p.connected[prefix] = eligible && (!exists || prev)
		}
	}
	return p
}

func (p *peerNetworks) allows(ip netip.Addr) bool {
	if !ip.IsPrivate() {
		return true
	}
	if p == nil || p.self[ip] {
		return false
	}
	match, allowed := -1, false
	for prefix, eligible := range p.connected {
		if prefix.Bits() > match && prefix.Contains(ip) {
			match, allowed = prefix.Bits(), eligible
		}
	}
	if !allowed || p.physical == nil {
		return allowed
	}
	return p.connectedRoute(ip, p.physical.Snapshot())
}

func (p *peerNetworks) connectedRoute(ip netip.Addr, snapshot *underlay.Snapshot) bool {
	if snapshot == nil {
		return false
	}
	for _, route := range snapshot.Routes {
		if route.Prefix.Contains(ip) {
			return route.Prefix.Bits() > 0 && route.Connected() && p.lanInterfaces[route.Interface]
		}
	}
	return false
}

// RefreshPeerNetworks replaces the address policy without enumerating
// interfaces in packet send paths. Forget proofs that are no longer usable.
func (s *Selector) RefreshPeerNetworks(overlay string, physical *underlay.Network) {
	p := localPeerNetworks(overlay, physical)
	s.mu.Lock()
	defer s.mu.Unlock()
	if old := s.networks; old != nil && (!maps.Equal(old.self, p.self) ||
		!maps.Equal(old.connected, p.connected) || !maps.Equal(old.lanInterfaces, p.lanInterfaces)) {
		s.resetNetworkProofsLocked()
	}
	s.networks = p
	for peer, paths := range s.peers {
		for key := range paths {
			ap, err := netip.ParseAddrPort(key.addr)
			if err != nil || !p.allows(ap.Addr()) {
				delete(paths, key)
				delete(s.advertised[peer], key)
			}
		}
	}
}

func (s *Selector) sanitizeLocked(raw types.Endpoint) (types.Endpoint, bool) {
	ep, ok := sanitizeCandidateEndpoint(raw, s.allowLoopback, s.overlay)
	if !ok {
		return types.Endpoint{}, false
	}
	ap, _ := netip.ParseAddrPort(ep.Addr) // Canonicalized by sanitizeCandidateEndpoint.
	if !s.networks.allows(ap.Addr()) {
		return types.Endpoint{}, false
	}
	return ep, true
}
