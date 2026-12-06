package client

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/localapi"
)

type daemonInstanceInfo struct {
	ID           string `json:"instanceId"`
	PID          int    `json:"pid"`
	Service      bool   `json:"systemService"`
	RestartError string `json:"restartError"`
}

// Restart waits for the replacement engine on the same endpoint and in the
// same process. The caller supplies a deadline and, for service restarts or
// configuration changes, the credential from the enrolled local profile.
func (c *DaemonClient) Restart(ctx context.Context, expected, options, credential string) error {
	if c.autoFallback {
		endpoint := c.baseURL
		if _, ipc, ok := c.resolveAutoIPC(ctx); ok {
			endpoint = ipc
		}
		pinned := NewDaemonClient(endpoint, nil)
		pinned.SetToken(c.token)
		c = pinned
	}
	const path = "/local/v1/daemon"
	var old daemonInstanceInfo
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &old); err != nil {
		return err
	}
	if old.ID == "" || old.PID < 1 || (expected != "" && old.ID != expected) {
		return fmt.Errorf("daemon instance changed before restart")
	}
	req := localapi.RestartRequest{Options: options}
	if old.Service || options != "" {
		if credential == "" {
			credential = c.token
		}
		if credential == "" {
			return fmt.Errorf("cannot read the enrolled profile for this daemon")
		}
		req.Proof = localapi.RestartProof(credential, old.ID, options)
	}
	if err := c.doJSON(ctx, http.MethodPost, "/local/v1/restart?instance="+url.QueryEscape(old.ID), req, nil); err != nil {
		return err
	}
	tick := time.NewTicker(150 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for restarted daemon: %w", ctx.Err())
		case <-tick.C:
			var next daemonInstanceInfo
			if err := c.doJSON(ctx, http.MethodGet, path, nil, &next); err != nil || next.ID == "" || next.ID == old.ID {
				continue
			}
			if next.PID != old.PID || next.Service != old.Service {
				return fmt.Errorf("another process replaced the daemon during restart")
			}
			if next.RestartError != "" {
				return fmt.Errorf("restart failed; previous settings restored: %s", next.RestartError)
			}
			return nil
		}
	}
}
