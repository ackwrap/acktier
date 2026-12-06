package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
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

const ownerTrustPath = "/api/v1/node/owner-trust"

func (e *Engine) fetchOwnerTrust(ctx context.Context, server string) (*owner.Trust, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, server+ownerTrustPath, nil)
	if err != nil {
		return nil, err
	}
	resp, err := e.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("request center owner trust: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusNotFound {
			return nil, errors.New("this center has not completed owner setup yet")
		}
		return nil, fmt.Errorf("request center owner trust failed (HTTP %d)", resp.StatusCode)
	}
	var info types.OwnerTrustInfo
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&info); err != nil {
		return nil, fmt.Errorf("decode center owner trust: %w", err)
	}
	trust := owner.Trust{
		PublicKey:      strings.TrimSpace(info.OwnerPublicKey),
		MinimumVersion: max(info.MinimumVersion, 1),
	}
	if err := trust.Validate(); err != nil {
		return nil, fmt.Errorf("center advertised invalid owner trust: %w", err)
	}
	if info.OwnerNetworkID != "" && trust.NetworkID() != info.OwnerNetworkID {
		return nil, errors.New("center advertised mismatched owner trust and network ID")
	}
	return &trust, nil
}

func keylessChallengeURL(server, ownerNetworkID string) (string, error) {
	u, err := url.Parse(server + enrollmentproof.ChallengePath)
	if err != nil {
		return "", err
	}
	if id := strings.TrimSpace(ownerNetworkID); id != "" {
		q := u.Query()
		q.Set("ownerNetworkId", id)
		u.RawQuery = q.Encode()
	}
	return u.String(), nil
}

func (e *Engine) prepareKeylessProof(ctx context.Context, server string, req *types.RegisterRequest, cur state.ConfigState) error {
	challengeURL, err := keylessChallengeURL(server, req.OwnerNetworkID)
	if err != nil {
		return err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, challengeURL, nil)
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
	if challenge.Challenge == "" || challenge.OwnerNetworkID != req.OwnerNetworkID {
		return errors.New("enrollment challenge does not match the selected owner's network")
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
