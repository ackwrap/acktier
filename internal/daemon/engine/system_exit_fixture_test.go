//go:build linux || darwin || windows

package engine_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/engine"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/server/control"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
	"golang.org/x/net/dns/dnsmessage"
)

type systemExitControl struct {
	url, key string
	admin    *client.AdminClient
	srv      *control.Server
}

func startSystemExitControl(t *testing.T) systemExitControl {
	t.Helper()
	db, err := store.NewFileStore("")
	if err != nil {
		t.Fatal(err)
	}
	key, err := db.CreatePreAuthKey("system exit test", true, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ctrlSrv := control.NewServer(control.Config{AdminToken: "adm", PublicHost: "127.0.0.1"}, db)
	server := httptest.NewServer(ctrlSrv.Handler())
	t.Cleanup(server.Close)
	return systemExitControl{server.URL, key.Key, client.NewAdminClient(server.URL, "adm", nil), ctrlSrv}
}

func (c systemExitControl) startGateway(t *testing.T, ctx context.Context, v4, v6 netip.Addr) (*engine.Engine, types.NetMap) {
	t.Helper()
	cfg, err := state.LoadOrCreate("")
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udp.Close() })
	// Read the complete request and exercise TCP half-close. A net.Pipe
	// closed after the first Read can reset clients sending split headers.
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Connection", "close")
		_, _ = io.WriteString(w, "exit")
	}))
	t.Cleanup(origin.Close)
	gateway, err := engine.New(engine.Options{
		State: cfg, TUN: tun.NewMemoryDevice("exit-gw", 1280), UDPConn: udp,
		GatewayTCPDial: func(ctx context.Context, _, addr string) (net.Conn, error) {
			dst, err := netip.ParseAddrPort(addr)
			if err != nil || dst.Port() != 80 || (dst.Addr() != v4 && dst.Addr() != v6) {
				return nil, fmt.Errorf("unexpected host dial %s", addr)
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", origin.Listener.Addr().String())
		},
		ExitDNSQuery: func(_ context.Context, raw []byte) ([]byte, error) {
			var msg dnsmessage.Message
			if err := msg.Unpack(raw); err != nil {
				return nil, err
			}
			msg.Response, msg.RecursionAvailable = true, true
			q := msg.Questions[0]
			answer := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 30}}
			switch {
			case q.Type == dnsmessage.TypeA && v4.IsValid():
				answer.Body = &dnsmessage.AResource{A: v4.As4()}
			case q.Type == dnsmessage.TypeAAAA && v6.IsValid():
				answer.Body = &dnsmessage.AAAAResource{AAAA: v6.As16()}
			}
			if answer.Body != nil {
				msg.Answers = []dnsmessage.Resource{answer}
			}
			return msg.Pack()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := gateway.Close(); err != nil {
			t.Errorf("close test gateway: %v", err)
		}
	})
	defaults := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	if v6.IsValid() {
		defaults = append(defaults, netip.MustParsePrefix("::/0"))
	}
	nm, err := gateway.Up(ctx, engine.UpRequest{ServerURL: c.url, AuthKey: c.key, Hostname: "gateway", AdvertisedRoutes: defaults})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.admin.ApproveRoutes(ctx, nm.Self.ID, defaults); err != nil {
		t.Fatal(err)
	}
	return gateway, *nm
}
