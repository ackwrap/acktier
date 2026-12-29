// Package mobilevpn runs an AckTier node and optional trusted-node signer
// inside a mobile VPN provider.
package mobilevpn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/ackwrap/acktier/internal/daemon/engine"
	"github.com/ackwrap/acktier/internal/daemon/enrollment"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/trustednode"
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/secfile"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

var (
	ErrRunning    = errors.New("disconnect the VPN before changing enrollment")
	ErrNotRunning = errors.New("connect the VPN before running live diagnostics")
)

type JoinRequest struct {
	ServerURL string `json:"serverUrl"`
	AuthKey   string `json:"authKey"`
	Hostname  string `json:"hostname"`
}

type UIPreferences struct {
	Language  string `json:"language,omitempty"`
	ThemeMode string `json:"themeMode,omitempty"`
}

type Status struct {
	Ready          bool                        `json:"ready"`
	Pending        bool                        `json:"pending"`
	ServerURL      string                      `json:"serverUrl,omitempty"`
	NodeKey        string                      `json:"nodeKey,omitempty"`
	Hostname       string                      `json:"hostname,omitempty"`
	TrustImported  bool                        `json:"trustImported"`
	TrustPublicKey string                      `json:"trustPublicKey,omitempty"`
	TrustNetworkID string                      `json:"trustNetworkId,omitempty"`
	Running        bool                        `json:"running"`
	Authorized     bool                        `json:"authorized"`
	Connected      bool                        `json:"connected"`
	Interface      *Interface                  `json:"interface,omitempty"`
	MTU            int                         `json:"mtu,omitempty"`
	NodeStatus     *client.StatusResponse      `json:"nodeStatus,omitempty"`
	Mesh           *client.MeshStatusReport    `json:"mesh,omitempty"`
	Trusted        *trustednode.Status         `json:"trusted,omitempty"`
	Preferences    *UIPreferences              `json:"preferences,omitempty"`
	NetworkMode    string                      `json:"networkMode,omitempty"`
	Decentralized  *client.DecentralizedStatus `json:"decentralized,omitempty"`
}

type Controller struct {
	mu                sync.Mutex
	dir               string
	statePath         string
	trustPath         string
	trustedDir        string
	prefsPath         string
	pendingInvitePath string
	node              *client.Node
	tunnel            *tunnel
}

func New(dir string) *Controller {
	return &Controller{
		dir:               dir,
		statePath:         filepath.Join(dir, "node.json"),
		trustPath:         filepath.Join(dir, "enrollment-trust.json"),
		trustedDir:        filepath.Join(dir, "trusted-node"),
		prefsPath:         filepath.Join(dir, "ui-settings.json"),
		pendingInvitePath: filepath.Join(dir, "p2p-pending-invite.json"),
	}
}

func (c *Controller) TrustedDir() string {
	return c.trustedDir
}

func (c *Controller) savedTrust() (*owner.Trust, []byte) {
	trust, err := owner.LoadTrust(c.trustPath)
	if err != nil {
		return nil, nil
	}
	raw, _ := json.Marshal(trust)
	return &trust, raw
}

func (c *Controller) ImportTrust(raw []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	trust, err := owner.DecodeTrust(raw)
	if err != nil {
		return err
	}
	canonical, err := json.Marshal(trust)
	if err != nil {
		return err
	}
	return secfile.WritePrivate(c.trustPath, canonical)
}

func (c *Controller) ForgetTrust() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := os.Remove(c.trustPath); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (c *Controller) SavePreferences(prefs UIPreferences) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	clean := UIPreferences{}
	switch prefs.Language {
	case "en", "zh":
		clean.Language = prefs.Language
	}
	switch prefs.ThemeMode {
	case "light", "dark", "system":
		clean.ThemeMode = prefs.ThemeMode
	}
	raw, err := json.Marshal(clean)
	if err != nil {
		return err
	}
	return secfile.WritePrivate(c.prefsPath, raw)
}

func (c *Controller) readPreferencesLocked() *UIPreferences {
	var prefs UIPreferences
	if owner.ReadJSON(c.prefsPath, 4096, &prefs) != nil {
		return nil
	}
	if prefs.Language == "" && prefs.ThemeMode == "" {
		return nil
	}
	return &prefs
}

func (c *Controller) EnsureNodeKey() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.node != nil {
		return c.node.Status().SelfNodeKey, nil
	}
	st, err := state.LoadOrCreate(c.statePath)
	if err != nil {
		return "", err
	}
	return st.Get().NodeKey.Public().String(), nil
}

func ordinaryOptions() client.UpOptions {
	return client.UpOptions{
		RelayMode:        types.RelayModeOff,
		ExitNode:         "off",
		AdvertisedRoutes: []netip.Prefix{},
	}
}

func (c *Controller) Enroll(ctx context.Context, request JoinRequest) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.node != nil {
		return ErrRunning
	}
	opts := ordinaryOptions()
	opts.ServerURL, opts.AuthKey, opts.Hostname = request.ServerURL, request.AuthKey, request.Hostname
	_, trustRaw := c.savedTrust()
	opts.EnrollmentTrust = string(trustRaw)
	if strings.TrimSpace(opts.AuthKey) == "" && strings.TrimSpace(opts.EnrollmentTrust) == "" {
		opts.TrustOnFirstUse = true
	}
	err := enrollment.Register(ctx, c.statePath, "", opts)
	if errors.Is(err, engine.ErrAwaitingOwner) {
		return nil
	}
	return err
}

func (c *Controller) Start(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.node != nil {
		return nil
	}
	if d, wantRunning, err := c.readDecentralizedStateLocked(); err != nil {
		return err
	} else if d != nil && d.Enabled {
		if !wantRunning {
			stMgr, err := state.LoadOrCreate(c.statePath)
			if err != nil {
				return err
			}
			if err := stMgr.Update(func(s *state.ConfigState) { s.WantRunning = true }); err != nil {
				return err
			}
		}
		listeners, err := c.LoadTransportListeners()
		if err != nil {
			return err
		}
		device := newTunnel()
		cfg := client.DefaultNodeConfig(c.statePath)
		cfg.SetTransportListeners(listeners)
		cfg.HoldPeerTransport = true
		cfg.TUNMode, cfg.CustomTUN = client.TUNCustom, device
		cfg.RequireOwner = true
		cfg.DeferOwnerCheckUntilUp = true
		cfg.EnableUPnP, cfg.EnableLANDiscovery = false, false
		node, err := client.NewNode(cfg)
		if err != nil {
			_ = device.Close()
			return err
		}
		if d.PendingInvite == "" && !d.IsAdmin && (d.Authorization == nil || len(d.Authorization.Payload) == 0) {
			if pendingReq, ok := c.loadPendingInviteLocked(d.OwnerPubKey); ok {
				if _, err := node.JoinDecentralized(ctx, pendingReq); err != nil {
					return errors.Join(err, node.Close())
				}
				c.node, c.tunnel = node, device
				c.clearPendingInviteLocked()
				return nil
			}
		} else {
			c.clearPendingInviteLocked()
		}
		if err := node.ResumeDecentralizedIfConfigured(ctx); err != nil {
			return errors.Join(err, node.Close())
		}
		c.node, c.tunnel = node, device
		return nil
	}
	saved, err := enrollment.Read(c.statePath)
	if err != nil {
		return err
	}
	if !saved.Ready {
		return enrollment.ErrRequired
	}
	listeners, err := c.LoadTransportListeners()
	if err != nil {
		return err
	}
	device := newTunnel()
	cfg := client.DefaultNodeConfig(c.statePath)
	cfg.SetTransportListeners(listeners)
	cfg.HoldPeerTransport = true
	cfg.TUNMode, cfg.CustomTUN = client.TUNCustom, device
	cfg.RequireOwner = true
	cfg.EnableUPnP, cfg.EnableLANDiscovery = false, false
	node, err := client.NewNode(cfg)
	if err != nil {
		_ = device.Close()
		return err
	}
	if _, err := node.Up(ctx, ordinaryOptions()); err != nil {
		return errors.Join(err, node.Close())
	}
	c.node, c.tunnel = node, device
	return nil
}

// Attach takes ownership of the descriptor even if the current map no longer
// matches the one VpnService used to create the interface.
func (c *Controller) Attach(generation uint64, file io.ReadWriteCloser) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.node == nil || !c.node.Status().NetworkAuthorized {
		_ = file.Close()
		return ErrStaleInterface
	}
	return c.tunnel.attach(generation, file)
}

func (c *Controller) Stop() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.node == nil {
		return nil
	}
	node := c.node
	c.node, c.tunnel = nil, nil
	return node.Close()
}

func (c *Controller) Ping(ctx context.Context, target string) (*client.PingResult, error) {
	c.mu.Lock()
	node := c.node
	c.mu.Unlock()
	if node == nil || !node.Status().NetworkAuthorized {
		return nil, ErrNotRunning
	}
	return node.Ping(ctx, strings.TrimSpace(target))
}

func (c *Controller) NetCheck(ctx context.Context) (*client.NetCheckReport, error) {
	c.mu.Lock()
	node := c.node
	c.mu.Unlock()
	if node == nil || !node.Status().NetworkAuthorized {
		return nil, ErrNotRunning
	}
	report := node.NetCheck(ctx)
	return &report, nil
}

func (c *Controller) LookupDNS(host string) (map[string]string, error) {
	c.mu.Lock()
	node := c.node
	c.mu.Unlock()
	if node == nil || !node.Status().NetworkAuthorized {
		return nil, ErrNotRunning
	}
	v4, v6, fqdn, ok := node.LookupDNS(strings.TrimSpace(host))
	if !ok {
		return nil, fmt.Errorf("hostname %q was not found in MagicDNS", strings.TrimSpace(host))
	}
	out := map[string]string{"fqdn": fqdn}
	if v4.IsValid() {
		out["ipv4"] = v4.String()
	}
	if v6.IsValid() {
		out["ipv6"] = v6.String()
	}
	return out, nil
}

func (c *Controller) SetICMPSimulation(cfg types.ICMPSimulation) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.node == nil {
		return ErrNotRunning
	}
	return c.node.SetICMPSimulation(cfg)
}

func (c *Controller) SetPeerTransport(peer string, proto types.TransportProto) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.node == nil {
		return ErrNotRunning
	}
	return c.node.SetPeerTransport(peer, proto)
}

func (c *Controller) SetPeerRelay(peer, via string) error {
	return c.SetPeerRelayPath(peer, via, nil)
}

func (c *Controller) SetPeerRelayPath(peer, via string, hops []types.PeerRelayHopSpec) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.node == nil {
		return ErrNotRunning
	}
	return c.node.SetPeerRelayPath(peer, via, hops)
}

func (c *Controller) Roam() error {
	c.mu.Lock()
	node := c.node
	c.mu.Unlock()
	if node == nil {
		return ErrNotRunning
	}
	node.NotifyNetworkChange()
	return nil
}

func (c *Controller) Status() (Status, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	saved, err := enrollment.Read(c.statePath)
	if err != nil {
		return Status{}, err
	}
	trust, trustRaw := c.savedTrust()
	status := Status{
		Ready:         saved.Ready,
		Pending:       saved.Pending,
		ServerURL:     saved.ServerURL,
		NodeKey:       saved.NodeKeyString,
		Hostname:      saved.Hostname,
		TrustImported: len(trustRaw) != 0,
		Running:       c.node != nil,
		Preferences:   c.readPreferencesLocked(),
	}
	if trust != nil {
		status.TrustPublicKey = trust.PublicKey
		status.TrustNetworkID = trust.NetworkID()
	}
	if inspected, err := trustednode.Inspect(c.trustedDir); err == nil && inspected.Paired {
		status.Trusted = &inspected
	}
	if c.node != nil {
		nodeSt := c.node.Status()
		status.NetworkMode = nodeSt.NetworkMode
		status.Decentralized = nodeSt.Decentralized
		if nodeSt.NetworkMode == "decentralized" {
			status.Ready = true
		}
		if status.NodeKey == "" && nodeSt.SelfNodeKey != "" {
			status.NodeKey = nodeSt.SelfNodeKey
		}
		if nodeSt.NetworkAuthorized {
			config, attached := c.tunnel.snapshot()
			if config.IPv4.IsValid() || config.IPv6.IsValid() {
				status.Authorized = true
				status.Connected = attached
				status.Interface = &config
				status.MTU = c.tunnel.MTU()
				mesh := c.node.MeshStatus()
				status.NodeStatus = &nodeSt
				status.Mesh = &mesh
			}
		}
	} else if d, _, err := c.readDecentralizedStateLocked(); err != nil {
		return Status{}, err
	} else if d != nil && d.Enabled {
		ds := offlineDecentralizedStatus(d)
		status.Ready = true
		status.NetworkMode = "decentralized"
		status.Decentralized = &ds
	}
	return status, nil
}
