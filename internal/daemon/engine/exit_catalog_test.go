package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

func TestPublishedExitsIsolationAndRestore(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "node.json")
	custom := startTestSOCKS5Proxy(t, "alice", "test-secret")
	feedProxy := startTestSOCKS5Proxy(t, "", "")
	var uid atomic.Value
	uid.Store("node-one")
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"entries":[{"socks5_url":"socks5://%s","pool_name":"p","node_uid":%q,"node_name":"HK 01","status":"alive"}]}`, feedProxy.addr, uid.Load())
	}))
	defer feed.Close()
	eng, err := newTestExitUpstreamEngine(t, statePath, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	cfg := types.ExitPublication{Enabled: true, AllowDirect: true, Feed: feed.URL, Custom: []types.NamedExitProxy{{ID: "office", Name: "Office", URL: "socks5://alice:test-secret@" + custom.addr}}}
	if err := eng.SetExitPublication(cfg); err != nil {
		t.Fatal(err)
	}
	if eng.ExitUpstreamStatus().Enabled {
		t.Fatal("publication changed the default upstream")
	}
	var keys [3]types.PublicKey
	var src [3]netip.AddrPort
	for i := range keys {
		keys[i][0] = byte(i + 1)
		src[i] = netip.MustParseAddrPort(fmt.Sprintf("100.64.0.%d:5678", i+1))
		eng.mu.Lock()
		eng.peersByIP[src[i].Addr()] = &peerRuntime{nodeKey: keys[i]}
		eng.mu.Unlock()
	}
	var feedID string
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline) && feedID == ""; {
		page := eng.serveChoice(keys[0], choiceMessage{}).Page
		data, _ := json.Marshal(page)
		if strings.Contains(string(data), "test-secret") || strings.Contains(string(data), "socks5://") {
			t.Fatal("peer catalogue contains credentials or endpoints")
		}
		for _, c := range page.Choices {
			if c.Name == "HK 01" {
				feedID = c.ID
			}
		}
		if feedID == "" {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if feedID == "" {
		t.Fatal("feed not published")
	}
	selectID := func(i int, id string) {
		t.Helper()
		revision := eng.serveChoice(keys[i], choiceMessage{}).Revision
		if resp := eng.serveChoice(keys[i], choiceMessage{Set: &id, Revision: revision}); resp.Error != "" || resp.Page.Selected != id {
			t.Fatalf("select %d: %+v", i, resp)
		}
	}
	selectID(0, directChoice)
	selectID(1, feedID)
	selectID(2, "custom:office")
	tcp := netip.MustParseAddrPort(startTestTCPEcho(t))
	udp := netip.MustParseAddrPort(startTestUDPEcho(t))
	checkConn := func(i int, network string, dst netip.AddrPort) net.Conn {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second*2)
		defer cancel()
		conn, err := eng.dialChoiceFlow(ctx, network, src[i], dst)
		if err != nil {
			t.Fatalf("%d %s: %v", i, network, err)
		}
		echoChoice(t, conn)
		return conn
	}
	for i := range keys {
		checkConn(i, "tcp", tcp).Close()
		checkConn(i, "udp", udp).Close()
	}
	if custom.tcpHits.Load() != 1 || custom.udpHits.Load() != 1 || feedProxy.tcpHits.Load() != 1 || feedProxy.udpHits.Load() != 1 {
		t.Fatal("peers did not use independent TCP and UDP paths")
	}
	for _, choice := range eng.serveChoice(keys[0], choiceMessage{}).Page.Choices {
		if choice.Kind != "direct" && (!choice.TCPVerified || !choice.UDPVerified) {
			t.Fatal("missing observed protocol support", choice)
		}
	}
	directConn := checkConn(0, "tcp", tcp)
	defer directConn.Close()
	customConn := checkConn(2, "tcp", tcp)
	defer customConn.Close()
	feedProxy.ln.Close()
	if conn, err := eng.dialChoiceTCP(t.Context(), src[1], tcp); err == nil {
		conn.Close()
		t.Fatal("offline proxy failed open")
	}
	echoChoice(t, directConn)
	echoChoice(t, customConn)
	uid.Store("node-two")
	eng.feedWake <- struct{}{}
	for deadline := time.Now().Add(time.Second * 3); time.Now().Before(deadline); {
		if _, _, err := eng.selectedChoice(keys[1]); errors.Is(err, errChoiceUnavailable) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, _, err := eng.selectedChoice(keys[1]); !errors.Is(err, errChoiceUnavailable) {
		t.Fatal("recycled port reused previous node identity")
	}
	cfg.Enabled = false
	if err := eng.SetExitPublication(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.resolvePeerExitDNS(t.Context(), keys[2], buildSampleDNSQuery(123)); !errors.Is(err, errChoiceUnavailable) {
		t.Fatal("DNS failed open on disabled publication")
	}
	eng.Close()
	restarted, err := newTestExitUpstreamEngine(t, statePath, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if id, _, err := restarted.selectedChoice(keys[2]); id != "custom:office" || !errors.Is(err, errChoiceUnavailable) {
		t.Fatalf("restart lost pin: %s %v", id, err)
	}
}

func echoChoice(t *testing.T, c net.Conn) {
	t.Helper()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	var b [2]byte
	if _, err := io.ReadFull(c, b[:]); err != nil || string(b[:]) != "ok" {
		t.Fatalf("echo: %q, %v", b, err)
	}
}
