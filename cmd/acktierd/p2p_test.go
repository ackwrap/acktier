package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/engine"
	"github.com/ackwrap/acktier/internal/daemon/gossip"
	"github.com/ackwrap/acktier/internal/daemon/localapi"
	"github.com/ackwrap/acktier/internal/daemon/rendezvous"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

type cliTestHub struct {
	mu      sync.RWMutex
	clients map[string][]*cliTestRVClient
}

func newCLITestHub() *cliTestHub {
	return &cliTestHub{clients: make(map[string][]*cliTestRVClient)}
}

func (h *cliTestHub) Factory() func([]byte, []string) (rendezvous.Provider, error) {
	return func(rvKey []byte, _ []string) (rendezvous.Provider, error) {
		return &cliTestRVClient{hub: h, topic: hex.EncodeToString(rvKey)}, nil
	}
}

func (h *cliTestHub) register(c *cliTestRVClient) {
	h.mu.Lock()
	h.clients[c.topic] = append(h.clients[c.topic], c)
	h.mu.Unlock()
}

func (h *cliTestHub) unregister(c *cliTestRVClient) {
	h.mu.Lock()
	defer h.mu.Unlock()
	list := h.clients[c.topic]
	for i, item := range list {
		if item == c {
			h.clients[c.topic] = append(list[:i], list[i+1:]...)
			break
		}
	}
}

func (h *cliTestHub) publish(topic string, b rendezvous.Beacon) {
	h.mu.RLock()
	targets := append([]*cliTestRVClient(nil), h.clients[topic]...)
	h.mu.RUnlock()
	for _, c := range targets {
		c.deliver(b)
	}
}

type cliTestRVClient struct {
	hub      *cliTestHub
	topic    string
	mu       sync.RWMutex
	closed   bool
	handlers []func(rendezvous.Beacon)
}

func (c *cliTestRVClient) Start(ctx context.Context) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return rendezvous.ErrProviderClosed
	}
	c.mu.Unlock()
	c.hub.register(c)
	go func() {
		<-ctx.Done()
		_ = c.Close()
	}()
	return nil
}

func (c *cliTestRVClient) Publish(ctx context.Context, b rendezvous.Beacon) error {
	c.mu.RLock()
	closed := c.closed
	c.mu.RUnlock()
	if closed {
		return rendezvous.ErrProviderClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	c.hub.publish(c.topic, b)
	return nil
}

func (c *cliTestRVClient) Subscribe(fn func(rendezvous.Beacon)) {
	if fn == nil {
		return
	}
	c.mu.Lock()
	c.handlers = append(c.handlers, fn)
	c.mu.Unlock()
}

func (c *cliTestRVClient) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.mu.Unlock()
	c.hub.unregister(c)
	return nil
}

func (c *cliTestRVClient) deliver(b rendezvous.Beacon) {
	c.mu.RLock()
	if c.closed {
		c.mu.RUnlock()
		return
	}
	hs := slices.Clone(c.handlers)
	c.mu.RUnlock()
	for _, h := range hs {
		go h(b)
	}
}

type cliTestDaemon struct {
	url     string
	token   string
	nodeKey types.PublicKey
}

func startInProcessP2PDaemon(t *testing.T, dir, name string, hub *cliTestHub) *cliTestDaemon {
	t.Helper()
	st, err := state.LoadOrCreate(filepath.Join(dir, name+".json"))
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	eng, err := engine.New(engine.Options{
		State:              st,
		TUN:                tun.NewMemoryDevice("cli-"+name, 1420),
		UDPConn:            udpConn,
		RendezvousProvider: hub.Factory(),
	})
	if err != nil {
		_ = udpConn.Close()
		t.Fatalf("engine.New: %v", err)
	}
	t.Cleanup(func() { _ = eng.Close() })

	srv := localapi.NewServer(eng, "tok-"+name)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	return &cliTestDaemon{
		url:     ts.URL,
		token:   srv.Token(),
		nodeKey: st.Get().NodeKey.Public(),
	}
}

func TestClassifyCommandP2P(t *testing.T) {
	kind, cmd, rest := classifyCommand([]string{"p2p", "init", "--auto-ipv6"})
	if kind != dispatchSubcommand || cmd != "p2p" || !slices.Equal(rest, []string{"init", "--auto-ipv6"}) {
		t.Fatalf("classifyCommand(p2p) = (%v, %q, %v)", kind, cmd, rest)
	}

	var buf bytes.Buffer
	printUsage(&buf)
	if !strings.Contains(buf.String(), "acktierd p2p init|invite|join|approve|revoke|status|recovery-export|recovery-import") {
		t.Fatalf("usage missing p2p line:\n%s", buf.String())
	}
}

func TestWrapLocalAPIHandlerCancelsAutoUpOnP2PTransitions(t *testing.T) {
	const token = "lapi_p2p_test_token"
	paths := []string{
		"/local/v1/p2p/init",
		"/local/v1/p2p/join",
		"/local/v1/p2p/recovery/import",
	}
	for _, p := range paths {
		t.Run(p, func(t *testing.T) {
			var canceled atomic.Bool
			h := wrapLocalAPIHandler(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusOK)
				}),
				token,
				func(context.Context) { canceled.Store(true) },
			)

			// Unauthorized request must NOT cancel auto-up.
			reqBad := httptest.NewRequest(http.MethodPost, p, nil)
			recBad := httptest.NewRecorder()
			h.ServeHTTP(recBad, reqBad)
			if canceled.Load() {
				t.Fatalf("unauthorized %s should not trigger manual control cancel", p)
			}

			// Authorized request MUST cancel auto-up.
			reqOK := httptest.NewRequest(http.MethodPost, p, nil)
			reqOK.Header.Set("Authorization", "Bearer "+token)
			recOK := httptest.NewRecorder()
			h.ServeHTTP(recOK, reqOK)
			if !canceled.Load() {
				t.Fatalf("authorized %s did not trigger manual control cancel", p)
			}
		})
	}
}

func TestP2PCLICommandsAgainstLocalAPI(t *testing.T) {
	hub := newCLITestHub()
	tmp := t.TempDir()

	daemonA := startInProcessP2PDaemon(t, tmp, "a", hub)
	daemonB := startInProcessP2PDaemon(t, tmp, "b", hub)
	daemonC := startInProcessP2PDaemon(t, tmp, "c", hub)

	tokens := map[string]string{
		daemonA.url: daemonA.token,
		daemonB.url: daemonB.token,
		daemonC.url: daemonC.token,
	}
	clientFactory := func(apiURL string) *client.DaemonClient {
		dc := client.NewDaemonClient(apiURL, nil)
		dc.SetToken(tokens[apiURL])
		return dc
	}

	runCLI := func(args ...string) (string, error) {
		var out, errBuf bytes.Buffer
		err := runP2PWithIO("", args, &out, &errBuf, clientFactory)
		return out.String(), err
	}

	// 1. p2p init on A.
	out, err := runCLI("init", "--api", daemonA.url, "--hostname", "cli-admin", "--auto-ipv6", "--json")
	if err != nil {
		t.Fatalf("p2p init: %v", err)
	}
	var stA client.DecentralizedStatus
	if err := json.Unmarshal([]byte(out), &stA); err != nil {
		t.Fatalf("decode init json: %v\n%s", err, out)
	}
	if !stA.Enabled || !stA.IsAdmin || stA.PolicyVersion != 1 {
		t.Fatalf("unexpected init status: %+v", stA)
	}

	// 2. p2p status (human output).
	out, err = runCLI("status", "--api", daemonA.url)
	if err != nil {
		t.Fatalf("p2p status: %v", err)
	}
	if !strings.Contains(out, "enabled (admin)") || !strings.Contains(out, stA.NetworkID) {
		t.Fatalf("unexpected status output:\n%s", out)
	}

	// 3. p2p invite on A (manual approval).
	out, err = runCLI("invite", "--api", daemonA.url, "--ttl", "10m", "--json")
	if err != nil {
		t.Fatalf("p2p invite: %v", err)
	}
	var inv client.DecentralizedInviteResponse
	if err := json.Unmarshal([]byte(out), &inv); err != nil {
		t.Fatalf("decode invite json: %v", err)
	}
	if !strings.HasPrefix(inv.URI, gossip.InviteSchemePrefix) || inv.AutoApprove {
		t.Fatalf("unexpected invite response: %+v", inv)
	}

	// 4. p2p join on B.
	out, err = runCLI("join", "--api", daemonB.url, "--invite", inv.URI, "--hostname", "cli-member", "--json")
	if err != nil {
		t.Fatalf("p2p join: %v", err)
	}
	var stB client.DecentralizedStatus
	if err := json.Unmarshal([]byte(out), &stB); err != nil || !stB.Enabled || stB.IsAdmin {
		t.Fatalf("unexpected join status: err=%v st=%+v", err, stB)
	}

	// Wait for B to appear in A's pending joins.
	deadline := time.Now().Add(5 * time.Second)
	for {
		statusOut, err := runCLI("status", "--api", daemonA.url, "--json")
		if err == nil {
			var cur client.DecentralizedStatus
			if json.Unmarshal([]byte(statusOut), &cur) == nil && len(cur.PendingJoins) > 0 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for cli-member pending join")
		}
		time.Sleep(25 * time.Millisecond)
	}

	// 5. p2p approve on A with flags before AND after positional node-key.
	out, err = runCLI("approve", "--api", daemonA.url, daemonB.nodeKey.String(), "--json")
	if err != nil {
		t.Fatalf("p2p approve: %v", err)
	}
	if err := json.Unmarshal([]byte(out), &stA); err != nil || stA.PolicyVersion != 2 {
		t.Fatalf("expected policy v2 after approve, err=%v st=%+v", err, stA)
	}

	// 6. p2p revoke on A.
	out, err = runCLI("revoke", "--api", daemonA.url, daemonB.nodeKey.String(), "--json")
	if err != nil {
		t.Fatalf("p2p revoke: %v", err)
	}
	if err := json.Unmarshal([]byte(out), &stA); err != nil || stA.PolicyVersion != 3 {
		t.Fatalf("expected policy v3 after revoke, err=%v st=%+v", err, stA)
	}

	// 7. p2p recovery-export on A -> writes owner-only recovery file.
	recPath := filepath.Join(tmp, "owner-recovery.json")
	out, err = runCLI("recovery-export", "--api", daemonA.url, "--out", recPath, "--passphrase", "cli-secret-pass")
	if err != nil {
		t.Fatalf("p2p recovery-export: %v", err)
	}
	if !strings.Contains(out, recPath) {
		t.Fatalf("expected output path in recovery-export stdout:\n%s", out)
	}
	raw, err := os.ReadFile(recPath)
	if err != nil || len(raw) == 0 {
		t.Fatalf("recovery file missing or empty: err=%v len=%d", err, len(raw))
	}

	// 8. p2p recovery-import on C -> restores admin at min-version 6.
	out, err = runCLI("recovery-import", "--api", daemonC.url, "--in", recPath, "--passphrase", "cli-secret-pass", "--hostname", "cli-recovered", "--min-version", "6", "--json")
	if err != nil {
		t.Fatalf("p2p recovery-import: %v", err)
	}
	var stC client.DecentralizedStatus
	if err := json.Unmarshal([]byte(out), &stC); err != nil {
		t.Fatalf("decode recovery-import json: %v", err)
	}
	if !stC.Enabled || !stC.IsAdmin || stC.NetworkID != stA.NetworkID || stC.PolicyVersion != 6 {
		t.Fatalf("unexpected recovery-import status: %+v", stC)
	}
}

func TestWriteStatusOutputDecentralizedAndDualSymNAT(t *testing.T) {
	priv, err := types.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("GeneratePrivateKey: %v", err)
	}
	st := &client.StatusResponse{
		State:       "Running",
		TUNName:     "acktier-mem0",
		NetworkMode: "decentralized",
		IPv4:        "10.77.0.1",
		SelfName:    "admin-a",
		SelfNodeKey: "abcd1234",
		Decentralized: &client.DecentralizedStatus{
			Enabled:       true,
			IsAdmin:       true,
			NetworkID:     "net_test",
			PolicyVersion: 3,
			PendingJoins: []gossip.PendingJoin{
				{NodeKey: priv.Public(), Hostname: "new-laptop", ReceivedAt: time.Now().UTC()},
			},
		},
		Peers: []client.PeerStatus{
			{
				IPv4:              "10.77.0.2",
				Name:              "sym-peer",
				OS:                "linux",
				Online:            true,
				ActivePath:        "idle",
				DirectBlockReason: string(engine.DirectBlockDualIPv4SymmetricNAT),
			},
		},
	}

	var buf bytes.Buffer
	writeStatusOutput(&buf, st)
	out := buf.String()
	for _, want := range []string{
		"Mode: decentralized (admin, policy v3) | Pending joins: 1",
		"[dual_ipv4_symmetric_nat]",
		"pure IPv4 dual Symmetric NAT",
		"IPv6",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("status output missing %q:\n%s", want, out)
		}
	}
}
