// Package mobilevpn runs an ordinary AckTier node inside a mobile VPN provider.
package mobilevpn

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sync"

	"github.com/ackwrap/acktier/internal/daemon/engine"
	"github.com/ackwrap/acktier/internal/daemon/enrollment"
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/secfile"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

var ErrRunning = errors.New("disconnect the VPN before changing enrollment")

type JoinRequest struct {
	ServerURL string `json:"serverUrl"`
	AuthKey   string `json:"authKey"`
	Hostname  string `json:"hostname"`
}

type Status struct {
	Ready         bool       `json:"ready"`
	Pending       bool       `json:"pending"`
	ServerURL     string     `json:"serverUrl,omitempty"`
	TrustImported bool       `json:"trustImported"`
	Running       bool       `json:"running"`
	Authorized    bool       `json:"authorized"`
	Connected     bool       `json:"connected"`
	Interface     *Interface `json:"interface,omitempty"`
	MTU           int        `json:"mtu,omitempty"`
}

type Controller struct {
	mu        sync.Mutex
	statePath string
	trustPath string
	node      *client.Node
	tunnel    *tunnel
}

func New(dir string) *Controller {
	return &Controller{
		statePath: filepath.Join(dir, "node.json"),
		trustPath: filepath.Join(dir, "enrollment-trust.json"),
	}
}

func (c *Controller) savedTrust() []byte {
	trust, err := owner.LoadTrust(c.trustPath)
	if err != nil {
		return nil
	}
	raw, _ := json.Marshal(trust)
	return raw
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
	opts.EnrollmentTrust = string(c.savedTrust())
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
	saved, err := enrollment.Read(c.statePath)
	if err != nil {
		return err
	}
	if !saved.Ready {
		return enrollment.ErrRequired
	}
	device := newTunnel()
	cfg := client.DefaultNodeConfig(c.statePath)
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

func (c *Controller) Status() (Status, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	saved, err := enrollment.Read(c.statePath)
	if err != nil {
		return Status{}, err
	}
	status := Status{
		Ready:         saved.Ready,
		Pending:       saved.Pending,
		ServerURL:     saved.ServerURL,
		TrustImported: len(c.savedTrust()) != 0,
		Running:       c.node != nil,
	}
	if c.node != nil && c.node.Status().NetworkAuthorized {
		config, attached := c.tunnel.snapshot()
		if config.IPv4.IsValid() || config.IPv6.IsValid() {
			status.Authorized = true
			status.Connected = attached
			status.Interface = &config
			status.MTU = c.tunnel.MTU()
		}
	}
	return status, nil
}
