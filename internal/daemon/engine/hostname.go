package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"

	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/types"
)

// SetHostname persists a new self-reported display hostname (UTF-8 safe, e.g.
// Chinese labels) and, if registered and connected, immediately updates the
// control server so all peers receive the updated topology without restarting.
func (e *Engine) SetHostname(ctx context.Context, hostname string) error {
	hostname = types.NormalizeHostname(hostname)
	if hostname == "" {
		return errors.New("hostname cannot be empty")
	}
	e.hostnameMu.Lock()
	defer e.hostnameMu.Unlock()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	e.sessionMu.Lock()
	req, session, err := e.hostnameRequestLocked(ctx, hostname)
	e.sessionMu.Unlock()
	if err != nil || req == nil {
		return err
	}
	stop := context.AfterFunc(session, cancel)
	defer stop()
	if session.Err() != nil {
		return session.Err()
	}

	resp, err := e.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("report hostname: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("update hostname failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	// The registration updates metadata only. Apply topology through the
	// authenticated stream, never from a response that could outlive its session.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, types.MaxControlMessageBytes))
	return ctx.Err()
}

func (e *Engine) hostnameRequestLocked(ctx context.Context, hostname string) (*http.Request, context.Context, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	select {
	case <-e.closedCh:
		return nil, nil, net.ErrClosed
	default:
	}
	if err := e.stateMgr.Update(func(s *state.ConfigState) { s.Hostname = hostname }); err != nil {
		return nil, nil, fmt.Errorf("persist hostname: %w", err)
	}
	cur := e.stateMgr.Get()
	serverURL := strings.TrimRight(strings.TrimSpace(cur.ServerURL), "/")
	originToken := e.stateMgr.TokenForServer(serverURL)
	if e.controlCtx == nil || originToken == "" {
		return nil, nil, nil
	}

	regReq := types.RegisterRequest{
		MachineKey:       cur.MachineKey.Public(),
		NodeKey:          cur.NodeKey.Public(),
		Hostname:         hostname,
		OS:               runtime.GOOS,
		IPv6Support:      tun.EnrollmentIPv6Support(e.tunDev),
		TransportPorts:   e.collectLocalTransportPorts(),
		Endpoints:        e.collectLocalEndpoints(),
		AdvertisedRoutes: cur.AdvertisedRoutes,
		CanRelay:         e.effectiveCanRelay(),
		MeshSourceRoute:  true,
		OwnerNetworkID:   e.ownerNetworkID,
	}
	bodyBytes, err := json.Marshal(regReq)
	if err != nil {
		return nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, serverURL+"/api/v1/node/register", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+originToken)

	return req, e.controlCtx, nil
}
