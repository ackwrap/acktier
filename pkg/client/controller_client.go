package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/securehttp"
	"github.com/ackwrap/acktier/pkg/types"
)

// ControllerNetworkIDHeader carries the target network ID so single-origin
// multi-tenant centers can resolve the tenant before verifying the request signature.
const ControllerNetworkIDHeader = "X-AckTier-Network-ID"

// ControllerClient authenticates to the center's delegated management listener
// using per-request Ed25519 challenge signatures (never sharing Web passwords,
// browser cookies, node tokens, or the owner's policy-signing root key).
type ControllerClient struct {
	baseURL           string
	networkID         string
	privateKey        ed25519.PrivateKey
	httpCli           *http.Client
	ownsTransport     bool
	trustedNode       bool
	allowInsecureHTTP bool
}

// SetAllowInsecureHTTP enables plaintext http:// center origins for lab testing.
func (c *ControllerClient) SetAllowInsecureHTTP(allow bool) {
	if c != nil {
		c.allowInsecureHTTP = allow
	}
}

// AllowInsecureHTTP reports whether plaintext http:// center origins are allowed.
func (c *ControllerClient) AllowInsecureHTTP() bool {
	return c != nil && c.allowInsecureHTTP
}

// NewTrustedNodeClient uses the bound node's Ed25519 signing key on the normal
// center control listener. This is separate from the transport NodeKey.
func NewTrustedNodeClient(serverURL, networkID string, privateKey ed25519.PrivateKey, customHTTP *http.Client) *ControllerClient {
	c := NewControllerClient(serverURL, networkID, privateKey, customHTTP)
	c.trustedNode = true
	return c
}

func (c *ControllerClient) managementPath(path string) string {
	if c.trustedNode {
		return owner.TrustedNodeAPIPath + strings.TrimPrefix(path, "/api/v1/admin")
	}
	return path
}

// PairTrustedNode consumes a one-time setup code and submits the first signed
// policy. Only the public trust and signed authorization leave the node.
func (c *ControllerClient) PairTrustedNode(ctx context.Context, code string, trust owner.Trust, env types.OwnerAuthorization) (uint64, error) {
	return c.PairTrustedNodeWithPolicy(ctx, code, trust, func(owner.AdminChallenge) (types.OwnerAuthorization, error) {
		return env, nil
	})
}

// PairTrustedNodeWithPolicy lets the signer review the paired center's defaults
// before building the initial authorization. The center never receives the key.
func (c *ControllerClient) PairTrustedNodeWithPolicy(
	ctx context.Context, code string, trust owner.Trust,
	sign func(owner.AdminChallenge) (types.OwnerAuthorization, error),
) (uint64, error) {
	if !c.trustedNode || trust.NetworkID() != c.networkID || len(c.privateKey) != ed25519.PrivateKeySize ||
		owner.NewTrust(c.privateKey.Public().(ed25519.PublicKey), 1).PublicKey != trust.PublicKey {
		return 0, fmt.Errorf("invalid trusted node pairing identity")
	}
	if err := c.validateTrustedCenterURL(); err != nil {
		return 0, err
	}
	ch, err := c.requestChallenge(ctx, owner.TrustedNodePairPath+"/challenge", code)
	if err != nil {
		return 0, err
	}
	env, err := sign(ch)
	if err != nil {
		return 0, err
	}
	if _, err := owner.Verify(trust, env); err != nil {
		return 0, err
	}
	raw, err := json.Marshal(struct {
		Trust         owner.Trust              `json:"trust"`
		Authorization types.OwnerAuthorization `json:"authorization"`
	}{trust, env})
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+owner.TrustedNodePairPath, bytes.NewReader(raw))
	if err != nil {
		return 0, err
	}
	proof, err := owner.FormatAdminProof(c.privateKey, c.networkID, ch.Challenge, req.Method, req.URL.RequestURI(), raw)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", proof)
	req.Header.Set(owner.TrustedNodePairCodeHeader, code)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return 0, fmt.Errorf("trusted node pairing failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var out struct{ Version uint64 }
	err = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&out)
	return out.Version, err
}

func (c *ControllerClient) validateTrustedCenterURL() error {
	return validateTrustedCenterURL(c.baseURL, c.allowInsecureHTTP)
}

// ValidateTrustedCenter checks that serverURL names the same trusted control
// origin as this client before the caller pairs, publishes, or issues a key.
func (c *ControllerClient) ValidateTrustedCenter(serverURL string) error {
	if c == nil || !c.trustedNode {
		return fmt.Errorf("a trusted node controller client is required")
	}
	serverURL = strings.TrimRight(strings.TrimSpace(serverURL), "/")
	if err := validateTrustedCenterURL(serverURL, c.allowInsecureHTTP); err != nil {
		return err
	}
	if err := c.validateTrustedCenterURL(); err != nil {
		return err
	}
	if state.NormalizeServerOrigin(c.baseURL) != state.NormalizeServerOrigin(serverURL) {
		return fmt.Errorf("trusted node client and target center must use the same origin")
	}
	return nil
}

func validateTrustedCenterURL(raw string, allowInsecureHTTP bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") ||
		(u.Scheme != "https" && (u.Scheme != "http" || (!allowInsecureHTTP && !isControllerLoopback(u.Hostname())))) {
		return fmt.Errorf("trusted node operations require an HTTPS center origin or local loopback HTTP (or pass --insecure-http for isolated lab testing)")
	}
	return nil
}

func isControllerLoopback(host string) bool {
	ip, err := netip.ParseAddr(host)
	return strings.EqualFold(host, "localhost") || (err == nil && ip.Unmap().IsLoopback())
}

func NewControllerClient(adminServerURL, networkID string, privateKey ed25519.PrivateKey, customHTTP *http.Client) *ControllerClient {
	owned := customHTTP == nil
	if owned {
		customHTTP = controllerHTTPClient(nil)
	}
	return &ControllerClient{
		baseURL:       strings.TrimRight(strings.TrimSpace(adminServerURL), "/"),
		networkID:     strings.TrimSpace(networkID),
		privateKey:    privateKey,
		httpCli:       securehttp.NoRedirects(customHTTP),
		ownsTransport: owned,
	}
}

func controllerHTTPClient(roots *x509.CertPool) *http.Client {
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
			IdleConnTimeout: 15 * time.Second,
		},
	}
}

// CloseIdleConnections releases the private pool after a short-lived control
// operation. The owner of an injected transport manages its own pool.
func (c *ControllerClient) CloseIdleConnections() {
	if c.ownsTransport {
		c.httpCli.CloseIdleConnections()
	}
}

func (c *ControllerClient) ConfigureTLS(caFile string) error {
	if strings.TrimSpace(caFile) == "" {
		return nil
	}
	pemBytes, err := os.ReadFile(caFile)
	if err != nil {
		return fmt.Errorf("read TLS CA file %s: %w", caFile, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return fmt.Errorf("TLS CA file %s contains no valid PEM certificates", caFile)
	}
	c.CloseIdleConnections()
	c.httpCli = securehttp.NoRedirects(controllerHTTPClient(pool))
	c.ownsTransport = true
	return nil
}

func (c *ControllerClient) challenge(ctx context.Context) (owner.AdminChallenge, error) {
	if c.trustedNode {
		if err := c.validateTrustedCenterURL(); err != nil {
			return owner.AdminChallenge{}, err
		}
	}
	return c.requestChallenge(ctx, c.managementPath(owner.AdminChallengePath), "")
}

func appendNetworkIDQuery(rawURL, networkID string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	if id := strings.TrimSpace(networkID); id != "" {
		q := u.Query()
		q.Set("networkId", id)
		u.RawQuery = q.Encode()
	}
	return u.String(), nil
}

func (c *ControllerClient) requestChallenge(ctx context.Context, path, pairingCode string) (owner.AdminChallenge, error) {
	var ch owner.AdminChallenge
	reqURL := c.baseURL + path
	if pairingCode == "" && c.networkID != "" {
		var err error
		reqURL, err = appendNetworkIDQuery(reqURL, c.networkID)
		if err != nil {
			return ch, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return ch, err
	}
	if pairingCode != "" {
		req.Header.Set(owner.TrustedNodePairCodeHeader, pairingCode)
	} else if c.networkID != "" {
		req.Header.Set(ControllerNetworkIDHeader, c.networkID)
	}
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return ch, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return ch, fmt.Errorf("challenge HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&ch); err != nil {
		return ch, err
	}
	return ch, nil
}

func (c *ControllerClient) doSigned(ctx context.Context, method, path string, reqBody any, respOut any) error {
	path = c.managementPath(path)
	ch, err := c.challenge(ctx)
	if err != nil {
		return err
	}
	netID := c.networkID
	if netID == "" {
		netID = ch.NetworkID
	} else if ch.NetworkID != "" && ch.NetworkID != netID {
		return fmt.Errorf("server networkId %s does not match expected %s", ch.NetworkID, netID)
	}
	var raw []byte
	if reqBody != nil {
		raw, err = json.Marshal(reqBody)
		if err != nil {
			return err
		}
	}
	fullURL := c.baseURL + path
	parsed, err := url.Parse(fullURL)
	if err != nil {
		return err
	}
	authHdr, err := owner.FormatAdminProof(c.privateKey, netID, ch.Challenge, method, parsed.RequestURI(), raw)
	if err != nil {
		return err
	}
	var bodyReader io.Reader
	if len(raw) > 0 {
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", authHdr)
	if netID != "" {
		req.Header.Set(ControllerNetworkIDHeader, netID)
	}
	if len(raw) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		return fmt.Errorf("controller %s %s failed (HTTP %d): %s", method, path, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	if respOut != nil {
		return json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(respOut)
	}
	return nil
}

func (c *ControllerClient) OwnerJoinRequests(ctx context.Context) ([]types.OwnerJoinRequest, error) {
	var out []types.OwnerJoinRequest
	err := c.doSigned(ctx, http.MethodGet, "/api/v1/admin/owner/requests", nil, &out)
	return out, err
}

func (c *ControllerClient) RejectOwnerJoinRequest(ctx context.Context, nodeKey string) error {
	return c.doSigned(ctx, http.MethodDelete, "/api/v1/admin/owner/requests/"+url.PathEscape(strings.TrimSpace(nodeKey)), nil, nil)
}

func (c *ControllerClient) Nodes(ctx context.Context) ([]types.PeerNode, error) {
	var out []types.PeerNode
	err := c.doSigned(ctx, http.MethodGet, "/api/v1/admin/nodes", nil, &out)
	return out, err
}

func (c *ControllerClient) GetOwnerAuthorization(ctx context.Context) (*types.OwnerAuthorization, error) {
	var env types.OwnerAuthorization
	if err := c.doSigned(ctx, http.MethodGet, "/api/v1/admin/owner/authorization", nil, &env); err != nil {
		return nil, err
	}
	return &env, nil
}

func (c *ControllerClient) PublishOwnerAuthorization(ctx context.Context, env types.OwnerAuthorization) (uint64, error) {
	var out struct {
		Version uint64 `json:"version"`
	}
	err := c.doSigned(ctx, http.MethodPut, "/api/v1/admin/owner/authorization", env, &out)
	return out.Version, err
}

func (c *ControllerClient) CreateKey(ctx context.Context, label string, reusable bool, ttlHours int) (types.PreAuthKey, error) {
	var out types.PreAuthKey
	err := c.doSigned(ctx, http.MethodPost, "/api/v1/admin/keys", map[string]any{
		"label": label, "reusable": reusable, "ttlHours": ttlHours,
	}, &out)
	return out, err
}

// ListPreAuthKeys returns enrollment metadata without key plaintext.
func (c *ControllerClient) ListPreAuthKeys(ctx context.Context) ([]types.PreAuthKey, error) {
	var out []types.PreAuthKey
	err := c.doSigned(ctx, http.MethodGet, "/api/v1/admin/keys", nil, &out)
	return out, err
}

func (c *ControllerClient) RevokeKey(ctx context.Context, id string) error {
	return c.doSigned(ctx, http.MethodDelete, "/api/v1/admin/keys/"+url.PathEscape(id), nil, nil)
}
