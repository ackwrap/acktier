package engine

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"

	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/enrollmentproof"
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/types"
)

func (e *Engine) registerNode(ctx context.Context, server string, req types.RegisterRequest, token string, cur state.ConfigState) (types.RegisterResponse, error) {
	keyless := req.OwnerNetworkID != "" && req.AuthKey == ""
	if !keyless || token != "" {
		resp, status, err := e.sendRegistration(ctx, server, req, token)
		// A pending request may have expired or been cleaned up. Re-prove
		// possession to submit it again, using the same persisted identity.
		if !keyless || status != http.StatusUnauthorized {
			return resp, err
		}
	}
	if err := e.prepareKeylessProof(ctx, server, &req, cur); err != nil {
		return types.RegisterResponse{}, err
	}
	resp, _, err := e.sendRegistration(ctx, server, req, "")
	return resp, err
}

func (e *Engine) fetchKeylessTrust(ctx context.Context, server string) (*owner.Trust, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, server+enrollmentproof.ChallengePath, nil)
	if err != nil {
		return nil, err
	}
	resp, err := e.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("request enrollment challenge: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusNotFound {
			return nil, errors.New("this center does not allow join requests without an enrollment code")
		}
		return nil, fmt.Errorf("request enrollment challenge failed (HTTP %d)", resp.StatusCode)
	}
	var challenge types.KeylessJoinChallenge
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&challenge); err != nil {
		return nil, fmt.Errorf("decode enrollment challenge: %w", err)
	}
	if strings.TrimSpace(challenge.OwnerPublicKey) == "" {
		return nil, nil
	}
	trust := owner.Trust{
		PublicKey:      strings.TrimSpace(challenge.OwnerPublicKey),
		MinimumVersion: max(challenge.MinimumVersion, 1),
	}
	if err := trust.Validate(); err != nil {
		return nil, fmt.Errorf("center advertised invalid owner trust: %w", err)
	}
	if challenge.OwnerNetworkID != "" && trust.NetworkID() != challenge.OwnerNetworkID {
		return nil, errors.New("center advertised mismatched owner trust and network ID")
	}
	return &trust, nil
}

func (e *Engine) prepareKeylessProof(ctx context.Context, server string, req *types.RegisterRequest, cur state.ConfigState) error {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, server+enrollmentproof.ChallengePath, nil)
	if err != nil {
		return err
	}
	resp, err := e.httpClient.Do(httpReq)
	if err != nil {
		return fmt.Errorf("request enrollment challenge: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusNotFound {
			return errors.New("this center does not allow join requests without an enrollment code")
		}
		return fmt.Errorf("request enrollment challenge failed (HTTP %d)", resp.StatusCode)
	}
	var challenge types.KeylessJoinChallenge
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&challenge); err != nil {
		return fmt.Errorf("decode enrollment challenge: %w", err)
	}
	if challenge.Challenge == "" || (req.OwnerNetworkID != "" && challenge.OwnerNetworkID != req.OwnerNetworkID) {
		return errors.New("enrollment challenge does not match the selected owner's network")
	}
	if req.OwnerNetworkID == "" {
		network, err := hex.DecodeString(challenge.OwnerNetworkID)
		if err != nil || len(network) != 32 {
			return errors.New("enrollment challenge has an invalid network ID")
		}
		req.OwnerNetworkID = challenge.OwnerNetworkID
	}
	machineSecret, err := cur.MachineKey.SharedSecret(challenge.ServerKey)
	if err != nil {
		return err
	}
	nodeSecret, err := cur.NodeKey.SharedSecret(challenge.ServerKey)
	if err != nil {
		return err
	}
	req.KeylessProof = &types.KeylessJoinProof{
		Challenge: challenge.Challenge,
		Recovery: inviteRecovery(cur.MachineKey, "keyless\x00"+req.OwnerNetworkID+"\x00"+
			state.NormalizeServerOrigin(server)+"\x00"+req.NodeKey.String()),
	}
	// The v1 proof signs the serialized registration. Older centers drop
	// this field before verifying it; advertise it in the authenticated heartbeat instead.
	req.MeshSourceRoute = false
	req.KeylessProof.MAC, err = enrollmentproof.MAC(*req, machineSecret, nodeSecret)
	return err
}

// submitUnpinnedEnrollment saves a coordination record only. An advertised
// network ID is not a trust anchor and cannot authorize any part of a NetMap.
func (e *Engine) submitUnpinnedEnrollment(ctx context.Context, epoch uint64, origin, hostname string, cur state.ConfigState) error {
	hostname = strings.TrimSpace(hostname)
	if hostname == "" {
		hostname = cur.Hostname
	}
	req := types.RegisterRequest{
		MachineKey: cur.MachineKey.Public(),
		NodeKey:    cur.NodeKey.Public(),
		Hostname:   hostname,
		OS:         runtime.GOOS,
	}
	var response types.RegisterResponse
	var err error
	if origin == state.NormalizeServerOrigin(cur.ServerURL) && cur.PendingOwnerNetworkID != "" {
		req.OwnerNetworkID = cur.PendingOwnerNetworkID
		response, err = e.registerNode(ctx, origin, req, cur.NodeTokens[origin], cur)
	} else {
		if err := e.prepareKeylessProof(ctx, origin, &req, cur); err != nil {
			return err
		}
		response, _, err = e.sendRegistration(ctx, origin, req, "")
	}
	if err != nil {
		return err
	}
	if response.NetMap.OwnerNetworkID != req.OwnerNetworkID || response.NetMap.Self.NodeKey != req.NodeKey {
		return errors.New("join response does not match the submitted node and network")
	}
	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	if epoch != e.sessionEpoch {
		return errors.New("join request superseded by another session change")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := e.stateMgr.Update(func(s *state.ConfigState) {
		s.ServerURL = origin
		s.Hostname = hostname
		s.NodeTokens[origin] = response.NodeToken
		s.PendingOwnerNetworkID = req.OwnerNetworkID
		s.WantRunning = false
	}); err != nil {
		return fmt.Errorf("persist join request: %w", err)
	}
	return ErrAwaitingOwner
}

func (e *Engine) sendRegistration(ctx context.Context, server string, req types.RegisterRequest, token string) (types.RegisterResponse, int, error) {
	var result types.RegisterResponse
	body, err := json.Marshal(req)
	if err != nil {
		return result, 0, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, server+"/api/v1/node/register", bytes.NewReader(body))
	if err != nil {
		return result, 0, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := e.httpClient.Do(httpReq)
	if err != nil {
		return result, 0, fmt.Errorf("register with %s: %w", server, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		return result, resp.StatusCode, fmt.Errorf("register failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, types.MaxControlMessageBytes)).Decode(&result); err != nil {
		return result, resp.StatusCode, fmt.Errorf("decode register response: %w", err)
	}
	if result.NodeToken == "" {
		return result, resp.StatusCode, errors.New("control server did not authorize this node")
	}
	return result, resp.StatusCode, nil
}
