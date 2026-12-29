package state

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"

	"github.com/ackwrap/acktier/internal/secfile"
	"github.com/ackwrap/acktier/pkg/types"
)

// NormalizeServerOrigin canonicalizes a Control Server URL into "scheme://host[:port]"
// so NodeTokens are strictly isolated per control-plane origin and never leaked across servers.
func NormalizeServerOrigin(rawURL string) string {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return ""
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return strings.ToLower(strings.TrimRight(rawURL, "/"))
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		return scheme + "://" + net.JoinHostPort(host, port)
	}
	if strings.Contains(host, ":") {
		return scheme + "://[" + host + "]"
	}
	return scheme + "://" + host
}

func generateLocalAPIToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return "lapi_" + hex.EncodeToString(b)
}

// ControlRelayEntry caches an online CanRelay peer learned from a signed NetMap
// so the node can bootstrap back to its Control Server through that peer if direct
// access to the Control Server is blocked across a restart.
type ControlRelayEntry struct {
	NodeKey   types.PublicKey  `json:"nodeKey"`
	Name      string           `json:"name,omitempty"`
	Endpoints []types.Endpoint `json:"endpoints,omitempty"`
}

// ExitUpstreamState persists optional exit-node upstream SOCKS5 proxy configuration.
type ExitUpstreamState struct {
	Proxies      []string `json:"proxies,omitempty"`
	Sub2ProxyURL string   `json:"sub2proxy,omitempty"`
	Mode         string   `json:"mode,omitempty"`
	DNSServers   []string `json:"dnsServers,omitempty"`
}

func (s *ExitUpstreamState) Clone() *ExitUpstreamState {
	if s == nil {
		return nil
	}
	return &ExitUpstreamState{
		Proxies:      append([]string(nil), s.Proxies...),
		Sub2ProxyURL: s.Sub2ProxyURL,
		Mode:         s.Mode,
		DNSServers:   append([]string(nil), s.DNSServers...),
	}
}

// ConfigState persists daemon identity keys and per-origin control server credentials on disk.
type ConfigState struct {
	MachineKey         types.PrivateKey                `json:"machineKey"`
	NodeKey            types.PrivateKey                `json:"nodeKey"`
	LocalAPIToken      string                          `json:"localApiToken,omitempty"`
	ServerURL          string                          `json:"serverUrl,omitempty"`
	NodeTokens         map[string]string               `json:"nodeTokens,omitempty"` // Normalized origin -> NodeToken
	LegacyNodeToken    string                          `json:"nodeToken,omitempty"`  // Migrated into NodeTokens[Origin(ServerURL)] and cleared
	Hostname           string                          `json:"hostname,omitempty"`
	AdvertisedRoutes   []netip.Prefix                  `json:"advertisedRoutes,omitempty"`
	ExitNode           string                          `json:"exitNode,omitempty"`
	ExitNodeKey        types.PublicKey                 `json:"exitNodeKey,omitzero"` // Pins the selected exit across DNS renames.
	AllowLANAccess     bool                            `json:"allowLanAccess"`
	BlockDirectBypass  bool                            `json:"blockDirectBypass,omitempty"`
	ICMPSimulation     types.ICMPSimulation            `json:"icmpSimulation"`
	ExitNoFallback     bool                            `json:"exitNoFallback,omitempty"`
	ExitBypass         []netip.Prefix                  `json:"exitBypass,omitempty"`
	ExitBypassDomains  []string                        `json:"exitBypassDomains,omitempty"`
	ExitBypassDNS      []string                        `json:"exitBypassDns,omitempty"`
	ExitUpstream       *ExitUpstreamState              `json:"exitUpstream,omitempty"`
	ExitPublication    types.ExitPublication           `json:"exitPublication,omitzero"`
	ExitChoices        map[string]string               `json:"exitChoices,omitempty"` // authenticated client public key -> published ID
	PeerTransport      types.TransportProto            `json:"peerTransport,omitempty"`
	PeerTransports     map[string]types.TransportProto `json:"peerTransports,omitempty"`
	PeerRelays         map[string]types.PublicKey      `json:"peerRelays,omitempty"`
	PeerRoutes         map[string][]types.PeerRouteHop `json:"peerRoutes,omitempty"`
	RelayMode          types.RelayMode                 `json:"relayMode,omitempty"` // "auto" (default) | "on" | "off"
	MaxRelayMbps       float64                         `json:"maxRelayMbps,omitempty"`
	CanRelay           bool                            `json:"canRelay,omitempty"`
	WantRunning        bool                            `json:"wantRunning,omitempty"`
	TransportListeners *types.TransportListeners       `json:"transportListeners,omitempty"`
	Owner              *OwnerState                     `json:"owner,omitempty"`
	Decentralized      *DecentralizedState             `json:"decentralized,omitempty"`
	ControlRelays      []ControlRelayEntry             `json:"controlRelays,omitempty"`
}

type Manager struct {
	mu    sync.RWMutex
	path  string
	state ConfigState
}

func LoadOrCreate(path string) (*Manager, error) {
	m := &Manager{path: path, state: ConfigState{AllowLANAccess: true}}
	if path != "" {
		if raw, err := os.ReadFile(path); err == nil && len(raw) > 0 {
			saved := struct {
				*ConfigState
				AllowLANAccess *bool `json:"allowLanAccess"`
			}{ConfigState: &m.state}
			if err := json.Unmarshal(raw, &saved); err != nil {
				return nil, err
			}
			if saved.AllowLANAccess != nil {
				m.state.AllowLANAccess = *saved.AllowLANAccess
			} else if m.state.ExitNode != "" {
				// Old state omitted false. Keep the isolation of an existing exit.
				m.state.AllowLANAccess = false
			}
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}

	dirty := false
	if m.state.NodeTokens == nil {
		m.state.NodeTokens = make(map[string]string)
	}
	if m.state.LegacyNodeToken != "" {
		if origin := NormalizeServerOrigin(m.state.ServerURL); origin != "" {
			m.state.NodeTokens[origin] = m.state.LegacyNodeToken
		}
		m.state.LegacyNodeToken = ""
		dirty = true
	}
	if m.state.MachineKey.IsZero() {
		mk, err := types.GeneratePrivateKey()
		if err != nil {
			return nil, err
		}
		m.state.MachineKey = mk
		dirty = true
	}
	if m.state.NodeKey.IsZero() {
		nk, err := types.GeneratePrivateKey()
		if err != nil {
			return nil, err
		}
		m.state.NodeKey = nk
		dirty = true
	}
	if m.state.LocalAPIToken == "" {
		m.state.LocalAPIToken = generateLocalAPIToken()
		dirty = true
	}
	if m.state.Hostname == "" {
		h, _ := os.Hostname()
		if h == "" {
			h = "acktier-node"
		}
		m.state.Hostname = h
		dirty = true
	}
	if dirty {
		if err := m.saveLocked(); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// RelayPolicy reads only scalar values needed by the forwarding path.
func (m *Manager) RelayPolicy() (types.RelayMode, bool, float64) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.state.RelayMode, m.state.CanRelay, m.state.MaxRelayMbps
}

func (m *Manager) Get() ConfigState {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cloneLocked()
}

func (m *Manager) cloneLocked() ConfigState {
	cp := m.state
	if cp.Owner != nil {
		owner := *cp.Owner
		cp.Owner = &owner
	}
	cp.Decentralized = cp.Decentralized.Clone()
	if cp.TransportListeners != nil {
		listeners := *cp.TransportListeners
		cp.TransportListeners = &listeners
	}
	cp.AdvertisedRoutes = append([]netip.Prefix(nil), m.state.AdvertisedRoutes...)
	cp.ExitBypass = append([]netip.Prefix(nil), m.state.ExitBypass...)
	cp.ExitBypassDomains = append([]string(nil), m.state.ExitBypassDomains...)
	cp.ExitBypassDNS = append([]string(nil), m.state.ExitBypassDNS...)
	cp.ExitUpstream = cp.ExitUpstream.Clone()
	cp.ExitChoices = maps.Clone(cp.ExitChoices)
	cp.ExitPublication.Custom = append([]types.NamedExitProxy(nil), cp.ExitPublication.Custom...)
	cp.PeerTransports = maps.Clone(m.state.PeerTransports)
	cp.PeerRelays = maps.Clone(m.state.PeerRelays)
	if m.state.PeerRoutes != nil {
		cp.PeerRoutes = make(map[string][]types.PeerRouteHop, len(m.state.PeerRoutes))
		for k, v := range m.state.PeerRoutes {
			cp.PeerRoutes[k] = append([]types.PeerRouteHop(nil), v...)
		}
	}
	if m.state.NodeTokens != nil {
		cp.NodeTokens = make(map[string]string, len(m.state.NodeTokens))
		for k, v := range m.state.NodeTokens {
			cp.NodeTokens[k] = v
		}
	}
	if len(m.state.ControlRelays) > 0 {
		cp.ControlRelays = make([]ControlRelayEntry, len(m.state.ControlRelays))
		for i, r := range m.state.ControlRelays {
			cp.ControlRelays[i] = ControlRelayEntry{
				NodeKey:   r.NodeKey,
				Name:      r.Name,
				Endpoints: append([]types.Endpoint(nil), r.Endpoints...),
			}
		}
	}
	return cp
}

// TokenForServer retrieves the saved NodeToken strictly scoped to serverURL's normalized origin.
func (m *Manager) TokenForServer(serverURL string) string {
	origin := NormalizeServerOrigin(serverURL)
	if origin == "" {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.state.NodeTokens[origin]
}

func (m *Manager) Update(fn func(s *ConfigState)) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	previous := m.state
	m.state = m.cloneLocked()
	if m.state.NodeTokens == nil {
		m.state.NodeTokens = make(map[string]string)
	}
	fn(&m.state)
	m.state.LegacyNodeToken = ""
	if err := m.saveLocked(); err != nil {
		m.state = previous
		return err
	}
	return nil
}

func (m *Manager) SetPeerTransports(links map[string]types.TransportProto) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	previousLinks, legacy := m.state.PeerTransports, m.state.PeerTransport
	m.state.PeerTransports = maps.Clone(links)
	m.state.PeerTransport = ""
	if err := m.saveLocked(); err != nil {
		m.state.PeerTransports, m.state.PeerTransport = previousLinks, legacy
		return err
	}
	return nil
}

func (m *Manager) SetPeerRelays(relays map[string]types.PublicKey) error {
	return m.SetPeerRelayState(relays, nil)
}

func (m *Manager) SetPeerRelayState(relays map[string]types.PublicKey, routes map[string][]types.PeerRouteHop) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	prevRelays, prevRoutes := m.state.PeerRelays, m.state.PeerRoutes
	m.state.PeerRelays = maps.Clone(relays)
	if len(routes) == 0 {
		m.state.PeerRoutes = nil
	} else {
		cloned := make(map[string][]types.PeerRouteHop, len(routes))
		for k, v := range routes {
			if len(v) > 0 {
				cloned[k] = append([]types.PeerRouteHop(nil), v...)
			}
		}
		m.state.PeerRoutes = cloned
	}
	if err := m.saveLocked(); err != nil {
		m.state.PeerRelays, m.state.PeerRoutes = prevRelays, prevRoutes
		return err
	}
	return nil
}

func (m *Manager) SetTransportListeners(value types.TransportListeners) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	previous := m.state.TransportListeners
	m.state.TransportListeners = &value
	if err := m.saveLocked(); err != nil {
		m.state.TransportListeners = previous
		return err
	}
	return nil
}

func (m *Manager) saveLocked() error {
	if m.path == "" {
		return nil
	}
	raw, err := json.MarshalIndent(m.state, "", "  ")
	if err != nil {
		return err
	}
	return secfile.WritePrivate(m.path, raw)
}
