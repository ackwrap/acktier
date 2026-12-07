package client

import (
	"context"
	"net/http"

	"github.com/ackwrap/acktier/internal/daemon/exitupstream"
)

// Re-export exit upstream SOCKS5 configuration and status types for SDK consumers.
type (
	ExitUpstreamConfig = exitupstream.Config
	ExitUpstreamStatus = exitupstream.Status
)

// ExitUpstreamStatus returns the current credential-redacted exit upstream status.
func (n *Node) ExitUpstreamStatus() ExitUpstreamStatus {
	return n.eng.ExitUpstreamStatus()
}

// SetExitUpstream configures or clears the exit-node upstream SOCKS5 proxy pool.
func (n *Node) SetExitUpstream(ctx context.Context, cfg ExitUpstreamConfig) (ExitUpstreamStatus, error) {
	st, err := n.eng.SetExitUpstream(ctx, cfg)
	if err == nil && n.apiSrv != nil {
		n.apiSrv.NotifyWatchers()
	}
	return st, err
}

// RotateExitUpstream switches the active exit upstream to a different random proxy in the pool.
func (n *Node) RotateExitUpstream(ctx context.Context) (ExitUpstreamStatus, error) {
	st, err := n.eng.RotateExitUpstream(ctx)
	if err == nil && n.apiSrv != nil {
		n.apiSrv.NotifyWatchers()
	}
	return st, err
}

// ExitUpstreamStatus queries the running daemon's exit upstream SOCKS5 status.
func (c *DaemonClient) ExitUpstreamStatus(ctx context.Context) (*ExitUpstreamStatus, error) {
	var out ExitUpstreamStatus
	if err := c.doJSON(ctx, http.MethodGet, "/local/v1/exit-upstream", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SetExitUpstream updates or clears the running daemon's exit upstream SOCKS5 configuration.
func (c *DaemonClient) SetExitUpstream(ctx context.Context, cfg ExitUpstreamConfig) (*ExitUpstreamStatus, error) {
	var out ExitUpstreamStatus
	if err := c.doJSON(ctx, http.MethodPut, "/local/v1/exit-upstream", cfg, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RotateExitUpstream rotates the running daemon's active exit upstream SOCKS5 proxy.
func (c *DaemonClient) RotateExitUpstream(ctx context.Context) (*ExitUpstreamStatus, error) {
	var out ExitUpstreamStatus
	if err := c.doJSON(ctx, http.MethodPost, "/local/v1/exit-upstream/rotate", map[string]any{}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
