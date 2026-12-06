package mobilevpn

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/trustednode"
)

type TrustedRequest struct {
	ServerURL       string `json:"serverUrl"`
	Code            string `json:"code"`
	Label           string `json:"label"`
	Reusable        bool   `json:"reusable"`
	Hours           int    `json:"hours"`
	KeyID           string `json:"keyId"`
	NodeKey         string `json:"nodeKey"`
	Policy          string `json:"policy"`
	MemberInput     string `json:"memberInput"`
	ExpectedVersion uint64 `json:"expectedVersion"`
	ValidForHours   int    `json:"validForHours,omitempty"`
}

func (c *Controller) resolveTrustedServer(explicit string) (string, error) {
	if s := strings.TrimSpace(explicit); s != "" {
		return s, nil
	}
	inspected, err := trustednode.Inspect(c.trustedDir)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(inspected.CenterURL) != "" {
		return inspected.CenterURL, nil
	}
	return "", errors.New("trusted node center URL is required")
}

func (c *Controller) TrustedPair(ctx context.Context, req TrustedRequest) (trustednode.Status, error) {
	server := strings.TrimSpace(req.ServerURL)
	code := strings.TrimSpace(req.Code)
	if server == "" {
		return trustednode.Status{}, errors.New("center URL is required")
	}
	if len(code) != 32 {
		return trustednode.Status{}, errors.New("invalid pairing code")
	}
	if err := trustednode.Prepare(c.trustedDir); err != nil {
		return trustednode.Status{}, err
	}
	cc, _, _, err := trustednode.Client(c.trustedDir, server, "")
	if err != nil {
		return trustednode.Status{}, err
	}
	if _, err := trustednode.Pair(ctx, cc, c.trustedDir, code); err != nil {
		return trustednode.Status{}, err
	}
	if err := trustednode.SaveConnection(c.trustedDir, server); err != nil {
		return trustednode.Status{}, err
	}
	return trustednode.Inspect(c.trustedDir)
}

func (c *Controller) TrustedConnect(ctx context.Context, serverURL string) (trustednode.Status, error) {
	server, err := c.resolveTrustedServer(serverURL)
	if err != nil {
		return trustednode.Status{}, err
	}
	cc, _, _, err := trustednode.Client(c.trustedDir, server, "")
	if err != nil {
		return trustednode.Status{}, err
	}
	if err := trustednode.Connect(ctx, cc, c.trustedDir, server); err != nil {
		return trustednode.Status{}, err
	}
	return trustednode.Inspect(c.trustedDir)
}

// TrustedJoinLocal requires the caller to hold the mobile profile lock.
func (c *Controller) TrustedJoinLocal(ctx context.Context, serverURL string) error {
	c.mu.Lock()
	if c.node != nil {
		c.mu.Unlock()
		return ErrRunning
	}
	statePath := c.statePath
	c.mu.Unlock()

	server, err := c.resolveTrustedServer(serverURL)
	if err != nil {
		return err
	}
	cc, _, _, err := trustednode.Client(c.trustedDir, server, "")
	if err != nil {
		return err
	}
	return trustednode.JoinLocal(ctx, cc, c.trustedDir, statePath, server, "", false)
}

func (c *Controller) TrustedList(ctx context.Context, serverURL, kind string) (any, error) {
	server, err := c.resolveTrustedServer(serverURL)
	if err != nil {
		return nil, err
	}
	cc, _, _, err := trustednode.Client(c.trustedDir, server, "")
	if err != nil {
		return nil, err
	}
	switch kind {
	case "requests":
		return cc.OwnerJoinRequests(ctx)
	case "nodes":
		return cc.Nodes(ctx)
	case "key-list":
		return cc.ListPreAuthKeys(ctx)
	default:
		return nil, fmt.Errorf("unknown trusted list %q", kind)
	}
}

func (c *Controller) TrustedCreateKey(ctx context.Context, req TrustedRequest) (any, error) {
	server, err := c.resolveTrustedServer(req.ServerURL)
	if err != nil {
		return nil, err
	}
	cc, _, _, err := trustednode.Client(c.trustedDir, server, "")
	if err != nil {
		return nil, err
	}
	hours := req.Hours
	if hours <= 0 {
		hours = 24
	}
	label := strings.TrimSpace(req.Label)
	if label == "" {
		label = "device"
	}
	return cc.CreateKey(ctx, label, req.Reusable, hours)
}

func (c *Controller) TrustedRevokeKey(ctx context.Context, req TrustedRequest) error {
	server, err := c.resolveTrustedServer(req.ServerURL)
	if err != nil {
		return err
	}
	id := strings.TrimSpace(req.KeyID)
	if id == "" {
		return errors.New("key ID is required")
	}
	cc, _, _, err := trustednode.Client(c.trustedDir, server, "")
	if err != nil {
		return err
	}
	return cc.RevokeKey(ctx, id)
}

func (c *Controller) TrustedRejectRequest(ctx context.Context, req TrustedRequest) error {
	server, err := c.resolveTrustedServer(req.ServerURL)
	if err != nil {
		return err
	}
	nodeKey := strings.TrimSpace(req.NodeKey)
	if nodeKey == "" {
		return errors.New("nodeKey is required")
	}
	cc, _, _, err := trustednode.Client(c.trustedDir, server, "")
	if err != nil {
		return err
	}
	return cc.RejectOwnerJoinRequest(ctx, nodeKey)
}

func (c *Controller) TrustedPrepareMember(ctx context.Context, req TrustedRequest) (any, error) {
	server, err := c.resolveTrustedServer(req.ServerURL)
	if err != nil {
		return nil, err
	}
	cc, signer, trust, err := trustednode.Client(c.trustedDir, server, "")
	if err != nil {
		return nil, err
	}
	return trustednode.PrepareMember(ctx, cc, signer, trust, bytes.NewReader([]byte(req.MemberInput)))
}

func (c *Controller) TrustedPublish(ctx context.Context, req TrustedRequest, renew bool) (string, error) {
	ttl := trustednode.DefaultSignedTTL
	switch req.ValidForHours {
	case 0:
	case 24, 168, 720:
		ttl = time.Duration(req.ValidForHours) * time.Hour
	default:
		return "", errors.New("authorization validity must be 24h, 7d, or 30d")
	}
	server, err := c.resolveTrustedServer(req.ServerURL)
	if err != nil {
		return "", err
	}
	cc, _, _, err := trustednode.Client(c.trustedDir, server, "")
	if err != nil {
		return "", err
	}
	var inline []byte
	path := filepath.Join(c.trustedDir, trustednode.PolicyFile)
	if !renew && strings.TrimSpace(req.Policy) != "" {
		inline = []byte(req.Policy)
		path = "-"
	}
	version, err := trustednode.Publish(
		ctx,
		cc,
		c.trustedDir,
		path,
		inline,
		ttl,
		renew,
		req.ExpectedVersion,
	)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("Published signed policy v%d.", version), nil
}
