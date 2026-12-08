package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/localapi"
	"github.com/ackwrap/acktier/internal/securehttp"
	"github.com/ackwrap/acktier/pkg/types"
)

// DefaultLocalAPIURL is the fallback loopback HTTP endpoint of a running acktierd instance.
const DefaultLocalAPIURL = "http://" + localapi.DefaultAddr

// DefaultIPCURL returns the default OS-kernel IPC endpoint ("pipe://..." on Windows, "unix://..." on Unix).
func DefaultIPCURL() string {
	return localapi.DefaultIPCAddr()
}

// DaemonLogEntry represents a single structured log record returned by Logs or streamed by Watch.
type DaemonLogEntry struct {
	Time    time.Time `json:"time"`
	Level   string    `json:"level"`
	Source  string    `json:"source"`
	Message string    `json:"message"`
}

// DaemonWatchEvent represents an NDJSON push event streamed from GET /local/v1/watch.
type DaemonWatchEvent struct {
	Type   string            `json:"type"`
	Time   time.Time         `json:"time"`
	Status *StatusResponse   `json:"status,omitempty"`
	Mesh   *MeshStatusReport `json:"mesh,omitempty"`
	Logs   []DaemonLogEntry  `json:"logs,omitempty"`
	Log    *DaemonLogEntry   `json:"log,omitempty"`
}

// DaemonClient is a typed Go SDK client for controlling an out-of-process `acktierd` service or daemon
// over OS-kernel IPC (Windows Named Pipe / Unix Domain Socket) or loopback HTTP.
type DaemonClient struct {
	baseURL      string
	ipcEndpoint  string
	autoFallback bool
	token        string
	httpClient   *http.Client
	streamClient *http.Client
}

func buildIPCTransport(endpoint string) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return localapi.DialIPC(ctx, endpoint)
		},
		DisableCompression:  true,
		MaxIdleConns:        4,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
	}
}

// NewDaemonClient creates a client targeting an acktierd LocalAPI endpoint.
// When apiURL is empty or "auto" (and httpCli is nil), it automatically prefers the host OS kernel IPC
// socket (Windows Named Pipe or Unix Domain Socket) and falls back to http://127.0.0.1:41920.
func NewDaemonClient(apiURL string, httpCli *http.Client) *DaemonClient {
	raw := strings.TrimSpace(apiURL)
	autoMode := (raw == "" || strings.EqualFold(raw, "auto")) && httpCli == nil

	if autoMode {
		tcpCli := securehttp.NoRedirects(&http.Client{Timeout: 15 * time.Second})
		streamTCPCli := securehttp.NoRedirects(&http.Client{})
		return &DaemonClient{
			baseURL:      DefaultLocalAPIURL,
			autoFallback: true,
			token:        localapi.ReadTokenFile(DefaultLocalAPIURL),
			httpClient:   tcpCli,
			streamClient: streamTCPCli,
		}
	}

	if raw == "" {
		raw = DefaultLocalAPIURL
	}
	kind, target := localapi.ParseEndpoint(raw)
	if (kind == "pipe" || kind == "unix") && httpCli == nil {
		ipcURI := localapi.FormatIPCEndpoint(kind, target)
		tr := buildIPCTransport(ipcURI)
		return &DaemonClient{
			baseURL:      "http://acktier-ipc",
			ipcEndpoint:  ipcURI,
			httpClient:   securehttp.NoRedirects(&http.Client{Transport: tr, Timeout: 15 * time.Second}),
			streamClient: securehttp.NoRedirects(&http.Client{Transport: buildIPCTransport(ipcURI)}),
		}
	}

	if httpCli == nil {
		httpCli = &http.Client{Timeout: 15 * time.Second}
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	cleanURL := strings.TrimRight(raw, "/")
	streamCli := *httpCli
	streamCli.Timeout = 0
	return &DaemonClient{
		baseURL:      cleanURL,
		token:        localapi.ReadTokenFile(cleanURL),
		httpClient:   securehttp.NoRedirects(httpCli),
		streamClient: securehttp.NoRedirects(&streamCli),
	}
}

// SetToken explicitly configures the LocalAPI bearer token (useful for in-process Node.LocalAPIHandler() SDK usage).
func (c *DaemonClient) SetToken(token string) {
	c.token = strings.TrimSpace(token)
}

func (c *DaemonClient) resolveAutoIPC(ctx context.Context) (*http.Client, string, bool) {
	if !c.autoFallback {
		return nil, "", false
	}
	for _, cand := range localapi.DefaultIPCDialCandidates() {
		probeCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
		conn, err := localapi.DialIPC(probeCtx, cand)
		cancel()
		if err == nil {
			_ = conn.Close()
			tr := buildIPCTransport(cand)
			return securehttp.NoRedirects(&http.Client{Transport: tr, Timeout: 15 * time.Second}), cand, true
		}
	}
	return nil, "", false
}

func (c *DaemonClient) Up(ctx context.Context, opts UpOptions) (*types.NetMap, error) {
	var out types.NetMap
	if err := c.doJSON(ctx, http.MethodPost, "/local/v1/up", opts, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *DaemonClient) Down(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodPost, "/local/v1/down", map[string]any{}, nil)
}

func (c *DaemonClient) Status(ctx context.Context) (*StatusResponse, error) {
	var out StatusResponse
	if err := c.doJSON(ctx, http.MethodGet, "/local/v1/status", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ShutdownDesktopForService stops the desktop instance using the enrollment
// that an authorized service install is about to import.
func (c *DaemonClient) ShutdownDesktopForService(ctx context.Context, instanceID, server string, nodeKey types.PublicKey) error {
	var instance struct {
		ID            string `json:"instanceId"`
		SystemService *bool  `json:"systemService"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/local/v1/daemon", nil, &instance); err != nil {
		return err
	}
	if instance.ID == "" || instance.SystemService == nil || *instance.SystemService {
		return fmt.Errorf("the running daemon is not a desktop instance")
	}
	if instance.ID != instanceID {
		return fmt.Errorf("the desktop daemon instance changed")
	}
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if nodeKey.IsZero() || status.SelfNodePublicKey != nodeKey.String() || status.ServerURL != server {
		return fmt.Errorf("the running daemon does not match the desktop enrollment")
	}
	return c.doJSON(ctx, http.MethodPost, "/local/v1/shutdown?instance="+url.QueryEscape(instance.ID), nil, nil)
}

func (c *DaemonClient) Mesh(ctx context.Context) (*MeshStatusReport, error) {
	var out MeshStatusReport
	if err := c.doJSON(ctx, http.MethodGet, "/local/v1/mesh", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *DaemonClient) NetCheck(ctx context.Context) (*NetCheckReport, error) {
	var out NetCheckReport
	if err := c.doJSON(ctx, http.MethodGet, "/local/v1/netcheck", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *DaemonClient) Logs(ctx context.Context) ([]DaemonLogEntry, error) {
	var out struct {
		Logs []DaemonLogEntry `json:"logs"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/local/v1/logs", nil, &out); err != nil {
		return nil, err
	}
	return out.Logs, nil
}

// Watch subscribes to GET /local/v1/watch over IPC or loopback HTTP and invokes onEvent for each NDJSON frame.
func (c *DaemonClient) Watch(ctx context.Context, onEvent func(DaemonWatchEvent) error) error {
	baseURL := c.baseURL
	cli := c.streamClient
	useBearer := c.ipcEndpoint == ""

	if _, ipcCand, ok := c.resolveAutoIPC(ctx); ok {
		baseURL = "http://acktier-ipc"
		cli = securehttp.NoRedirects(&http.Client{Transport: buildIPCTransport(ipcCand)})
		useBearer = false
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/local/v1/watch", nil)
	if err != nil {
		return err
	}
	if useBearer {
		tok := c.token
		if tok == "" {
			tok = localapi.ReadTokenFile(baseURL)
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}

	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		return fmt.Errorf("localapi GET /local/v1/watch failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev DaemonWatchEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			return err
		}
		if onEvent != nil {
			if err := onEvent(ev); err != nil {
				return err
			}
		}
	}
	if err := scanner.Err(); err != nil && ctx.Err() == nil {
		return err
	}
	return ctx.Err()
}

func (c *DaemonClient) Ping(ctx context.Context, target string, timeout time.Duration) (*PingResult, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	var out PingResult
	req := map[string]any{
		"target":    target,
		"timeoutMs": int(timeout.Milliseconds()),
	}
	if err := c.doJSON(ctx, http.MethodPost, "/local/v1/ping", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

type DNSLookupResult struct {
	FQDN string `json:"fqdn"`
	IPv4 string `json:"ipv4"`
	IPv6 string `json:"ipv6"`
}

func (c *DaemonClient) LookupDNS(ctx context.Context, host string) (*DNSLookupResult, error) {
	var out DNSLookupResult
	path := "/local/v1/dns?name=" + url.QueryEscape(host)
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *DaemonClient) SetExitNode(ctx context.Context, peer string) error {
	return c.SetExitNodeOptions(ctx, peer, nil)
}

func (c *DaemonClient) SetExitNodeOptions(ctx context.Context, peer string, allowLAN *bool) error {
	return c.SetExitNodeWithBypass(ctx, peer, allowLAN, nil)
}

// SetExitNodeWithBypass accepts IPs or CIDRs to route directly. Pass nil to
// retain the saved list, or an empty slice to clear it.
func (c *DaemonClient) SetExitNodeWithBypass(ctx context.Context, peer string, allowLAN *bool, bypass []string) error {
	return c.SetExitNodeWithOptions(ctx, peer, allowLAN, nil, bypass)
}

func (c *DaemonClient) SetExitNodeWithOptions(ctx context.Context, peer string, allowLAN, blockDirectBypass *bool, bypass []string) error {
	return c.SetExitNodeConfig(ctx, peer, allowLAN, blockDirectBypass, nil, bypass)
}

// ExitNodeRequest configures exit-node selection, guards, IP/CIDR bypass,
// domain direct-bypass rules, China Mainland bypass, and custom direct DNS over LocalAPI.
// Nil pointer or nil slice fields preserve saved settings; non-nil empty slices clear lists.
type ExitNodeRequest struct {
	ExitNode          string
	KeepExitNode      bool
	AllowLAN          *bool
	BlockDirectBypass *bool
	ExitNoFallback    *bool
	ExitBypass        []string
	ExitBypassDomains []string
	ExitBypassCN      *bool
	ExitBypassDNS     []string
}

func (c *DaemonClient) SetExitNodeConfig(ctx context.Context, peer string, allowLAN, blockDirectBypass, exitNoFallback *bool, bypass []string) error {
	return c.ApplyExitNodeOptions(ctx, ExitNodeRequest{
		ExitNode:          peer,
		AllowLAN:          allowLAN,
		BlockDirectBypass: blockDirectBypass,
		ExitNoFallback:    exitNoFallback,
		ExitBypass:        bypass,
	})
}

func (c *DaemonClient) ApplyExitNodeOptions(ctx context.Context, opts ExitNodeRequest) error {
	req := struct {
		ExitNode          *string   `json:"exitNode,omitempty"`
		AllowLAN          *bool     `json:"allowLanAccess,omitempty"`
		BlockDirectBypass *bool     `json:"blockDirectBypass,omitempty"`
		ExitNoFallback    *bool     `json:"exitNoFallback,omitempty"`
		Bypass            *[]string `json:"exitBypass,omitempty"`
		BypassDomains     *[]string `json:"exitBypassDomains,omitempty"`
		BypassCN          *bool     `json:"exitBypassCn,omitempty"`
		BypassDNS         *[]string `json:"exitBypassDns,omitempty"`
	}{
		AllowLAN:          opts.AllowLAN,
		BlockDirectBypass: opts.BlockDirectBypass,
		ExitNoFallback:    opts.ExitNoFallback,
		BypassCN:          opts.ExitBypassCN,
	}
	if !opts.KeepExitNode {
		exit := opts.ExitNode
		req.ExitNode = &exit
	}
	if opts.ExitBypass != nil {
		b := opts.ExitBypass
		req.Bypass = &b
	}
	if opts.ExitBypassDomains != nil {
		d := opts.ExitBypassDomains
		req.BypassDomains = &d
	}
	if opts.ExitBypassDNS != nil {
		ns := opts.ExitBypassDNS
		req.BypassDNS = &ns
	}
	return c.doJSON(ctx, http.MethodPost, "/local/v1/exit-node", req, nil)
}

func (c *DaemonClient) SetPeerTransport(ctx context.Context, peer string, proto types.TransportProto) error {
	return c.doJSON(ctx, http.MethodPost, "/local/v1/transport", map[string]string{
		"peer": peer, "peerTransport": string(proto),
	}, nil)
}

// SetPeerRelay selects the first transit peer or restores automatic routing with "auto".
func (c *DaemonClient) SetPeerRelay(ctx context.Context, peer, via string) error {
	return c.SetPeerRelayPath(ctx, peer, via, nil)
}

// SetPeerRelayPath configures a multi-hop relay chain and optional per-hop transport protocols.
func (c *DaemonClient) SetPeerRelayPath(ctx context.Context, peer, via string, hops []types.PeerRelayHopSpec) error {
	body := map[string]any{"peer": peer, "peerRelay": via}
	if len(hops) > 0 {
		body["hops"] = hops
	}
	return c.doJSON(ctx, http.MethodPost, "/local/v1/peer-relay", body, nil)
}

func (c *DaemonClient) NotifyNetworkChange(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodPost, "/local/v1/network-change", map[string]any{}, nil)
}

func (c *DaemonClient) SetHostname(ctx context.Context, hostname string) error {
	return c.doJSON(ctx, http.MethodPost, "/local/v1/hostname", map[string]string{
		"hostname": hostname,
	}, nil)
}

func (c *DaemonClient) doJSON(ctx context.Context, method, path string, reqBody any, respOut any) error {
	var rawBody []byte
	if reqBody != nil {
		var err error
		rawBody, err = json.Marshal(reqBody)
		if err != nil {
			return err
		}
	}

	baseURL := c.baseURL
	cli := c.httpClient
	useBearer := c.ipcEndpoint == ""

	if ipcCli, _, ok := c.resolveAutoIPC(ctx); ok {
		baseURL = "http://acktier-ipc"
		cli = ipcCli
		useBearer = false
	}

	var bodyReader io.Reader
	if rawBody != nil {
		bodyReader = bytes.NewReader(rawBody)
	}
	req, err := http.NewRequestWithContext(ctx, method, baseURL+path, bodyReader)
	if err != nil {
		return err
	}
	if rawBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if useBearer {
		tok := c.token
		if tok == "" {
			tok = localapi.ReadTokenFile(baseURL)
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}

	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		return fmt.Errorf("localapi %s %s failed (HTTP %d): %s", method, path, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	if respOut != nil {
		return json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(respOut)
	}
	return nil
}
