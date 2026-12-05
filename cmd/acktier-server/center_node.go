package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/server/control"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

// Keep the origin used to persist node credentials stable when the private
// loopback listener moves to a different port after a restart.
const centerNodeOrigin = "http://127.0.0.1:41921"

type centerNode struct {
	statePath string
	key       types.PublicKey
}

func prepareCenterNode(dataPath string) (*centerNode, error) {
	path := filepath.Clean(dataPath) + ".node"
	profile, err := state.LoadOrCreate(path)
	if err != nil {
		return nil, err
	}
	return &centerNode{statePath: path, key: profile.Get().NodeKey.Public()}, nil
}

func (c *centerNode) run(ctx context.Context, ctrl *control.Server, st *store.FileStore, mode client.TUNMode) error {
	// No control or data-plane resources are needed before the owner's signed
	// policy actually authorizes this identity, including on existing centers.
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		trust, pinned := st.OwnerTrust()
		if pinned && st.OwnerAllowsRelay(c.key, time.Now()) {
			return c.join(ctx, ctrl, trust, mode)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

func (c *centerNode) join(ctx context.Context, ctrl *control.Server, trust owner.Trust, mode client.TUNMode) error {
	local, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	private := &http.Server{
		Handler:           ctrl.CenterNodeHandler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	defer private.Close()
	go func() {
		if err := private.Serve(local); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[center-node] local control listener: %v", err)
		}
	}()

	dialer := net.Dialer{Timeout: 5 * time.Second}
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp4", local.Addr().String())
	}
	transport := &http.Transport{DialContext: dial}
	defer transport.CloseIdleConnections()
	cfg := client.DefaultNodeConfig(c.statePath)
	cfg.Hostname = owner.CenterNodeName
	cfg.TUNMode = mode
	cfg.EnableUPnP, cfg.EnableLANDiscovery = false, false
	cfg.RequireOwner, cfg.DeferOwnerCheckUntilUp = true, true
	cfg.HTTPClient = &http.Client{Transport: transport}
	cfg.RelayDial = dial
	node, err := client.NewNode(cfg)
	if err != nil {
		return fmt.Errorf("initialize in-process node: %w", err)
	}
	defer node.Close()

	pin, err := json.Marshal(trust)
	if err != nil {
		return err
	}
	for ctx.Err() == nil {
		attempt, cancel := context.WithTimeout(ctx, 15*time.Second)
		nm, err := node.Up(attempt, client.UpOptions{
			ServerURL: centerNodeOrigin, EnrollmentTrust: string(pin), RelayMode: types.RelayModeOff,
		})
		cancel()
		if err == nil {
			log.Printf("[center-node] joined as %s (%s)", nm.Self.Name, nm.Self.IPv4)
			<-ctx.Done()
			return nil
		}
		if ctx.Err() == nil {
			log.Printf("[center-node] enrollment: %v", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(3 * time.Second):
		}
	}
	return nil
}
