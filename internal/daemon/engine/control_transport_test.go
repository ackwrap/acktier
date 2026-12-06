package engine

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestControlTLSFailureAndReusedRelayConnection(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	center := httptest.NewTLSServer(handler)
	defer center.Close()
	// Direct connects successfully to TCP, but cannot complete TLS.
	broken := httptest.NewServer(handler)
	defer broken.Close()
	mgr, err := state.LoadOrCreate("")
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.Update(func(s *state.ConfigState) { s.ServerURL = center.URL }); err != nil {
		t.Fatal(err)
	}
	var d net.Dialer
	e := &Engine{stateMgr: mgr, directControlDial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return d.DialContext(ctx, network, broken.Listener.Addr().String())
	}}
	transport := newControlTransport(e, center.Client().Transport.(*http.Transport).Clone())
	defer transport.CloseIdleConnections()
	var relayDials atomic.Int32
	transport.relay.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		relayDials.Add(1)
		conn, err := d.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &controlRelayConn{Conn: conn, relay: "cn2rak"}, nil
	}
	do := func(ctx context.Context) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, center.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := transport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	do(t.Context()) // An unrelated request opens the TLS relay connection.
	if e.currentControlMapPath().kind() != "disconnected" || e.controlConnectionStatus.health.other.failures != 1 {
		t.Fatal("ordinary request published a map path or counted its failure incorrectly")
	}
	var a controlAttempt
	var reused atomic.Bool
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
		GotConn: func(i httptrace.GotConnInfo) { reused.Store(i.Reused) },
	})
	do(context.WithValue(ctx, controlMapAttemptKey{}, &a))
	if !a.directFailed || !a.relayed || a.relay != "cn2rak" || !reused.Load() || relayDials.Load() != 1 {
		t.Fatalf("map attempt %+v, reused=%v relay dials=%d", a, reused.Load(), relayDials.Load())
	}
	if e.currentControlMapPath().kind() != "disconnected" {
		t.Fatal("HTTP 200 without a validated map published a path")
	}
}

func TestControlRequestCompletionAfterDown(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	center := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/old" {
			close(entered)
			<-release
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer center.Close()
	defer close(release)
	mgr, err := state.LoadOrCreate("")
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.Update(func(s *state.ConfigState) { s.ServerURL = center.URL }); err != nil {
		t.Fatal(err)
	}
	e, err := New(Options{State: mgr, TUN: tun.NewMemoryDevice("session-test", 1280)})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	get := func(path string) error {
		resp, err := e.httpClient.Get(center.URL + path)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	done := make(chan error, 1)
	go func() { done <- get("/old") }()
	<-entered
	if err := e.Down(); err != nil {
		t.Fatal(err)
	}
	if err := get("/new"); err != nil {
		t.Fatal(err)
	}
	release <- struct{}{}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if health := e.controlConnectionStatus.health.other; health.failures != 0 {
		t.Fatalf("late 502 changed the new session: %+v", health)
	}
	if st := e.Status(); st.ControlMapPath != "disconnected" || st.ControlViaRelay != "" {
		t.Fatalf("late response published a stopped map stream: %s/%s", st.ControlMapPath, st.ControlViaRelay)
	}
}

func TestControlRegistrationLostReplyNotReplayed(t *testing.T) {
	var received atomic.Int32
	center := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		received.Add(1)
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		conn.Close()
	}))
	defer center.Close()
	mgr, err := state.LoadOrCreate("")
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.Update(func(s *state.ConfigState) { s.ServerURL = center.URL }); err != nil {
		t.Fatal(err)
	}
	var d net.Dialer
	e := &Engine{stateMgr: mgr, directControlDial: d.DialContext}
	transport := newControlTransport(e, &http.Transport{})
	defer transport.CloseIdleConnections()
	transport.relay.DialContext = d.DialContext
	client := &http.Client{Transport: transport}
	if _, err := client.Post(center.URL, "application/json", strings.NewReader("{}")); err == nil {
		t.Fatal("missing registration reply succeeded")
	}
	if received.Load() != 1 || e.controlConnectionStatus.health.other.failures != 1 {
		t.Fatalf("registration received %d times; health %+v", received.Load(), e.controlConnectionStatus.health.other)
	}
}

func TestControlMapStreamOutcomes(t *testing.T) {
	for _, tt := range []struct {
		name   string
		status int
		action string
		fails  int
	}{
		{"early EOF", 200, "eof", 2},
		{"early keepalive then EOF", 200, "early-keepalive", 2},
		{"sustained stream", 200, "sustained", 0},
		{"network change", 200, "cancel", 1},
		{"silent stream", 200, "idle", 2},
		{"session replaced", 200, "replace", 1},
		{"bad gateway", 502, "", 2},
		{"refused token", 403, "", 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				mgr, err := state.LoadOrCreate("")
				if err != nil {
					t.Fatal(err)
				}
				reader, writer := io.Pipe()
				defer writer.Close()
				health := controlRouteHealth{failures: 1}
				client := &http.Client{Transport: controlRoundTripFunc(func(r *http.Request) (*http.Response, error) {
					a := r.Context().Value(controlMapAttemptKey{}).(*controlAttempt)
					a.health = &health
					context.AfterFunc(r.Context(), func() { reader.CloseWithError(context.Canceled) })
					return &http.Response{StatusCode: tt.status, Body: reader}, nil
				})}
				e, err := New(Options{State: mgr, TUN: tun.NewMemoryDevice("map-test", 1280), HTTPClient: client})
				if err != nil {
					t.Fatal(err)
				}
				defer e.Close()
				session, stop := context.WithCancel(t.Context())
				defer stop()
				e.controlCtx = session
				e.running = true
				done := make(chan struct{})
				go func() {
					e.readControlMapStream(session, "http://center.test", "token")
					close(done)
				}()
				synctest.Wait()
				if tt.status == 200 {
					if p := e.currentControlMapPath(); p.kind() != "disconnected" {
						t.Fatalf("before first snapshot: %+v", p)
					}
					nm := types.NetMap{Revision: 1, Self: types.PeerNode{ID: 1, NodeKey: mgr.Get().NodeKey.Public()}}
					if err := json.NewEncoder(writer).Encode(types.MapStreamEvent{Type: "netmap", NetMap: &nm}); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
					if p := e.currentControlMapPath(); p.kind() != "direct" {
						t.Fatalf("after validated snapshot: %+v", p)
					}
					switch tt.action {
					case "early-keepalive":
						if err := json.NewEncoder(writer).Encode(types.MapStreamEvent{Type: "keepalive", Revision: nm.Revision}); err != nil {
							t.Fatal(err)
						}
					case "sustained":
						time.Sleep(30 * time.Second)
					case "cancel":
						e.mapStreamCancel()
					case "idle":
						// Leave the writer open until the stream's silence timer cancels the read.
						<-done
					case "replace":
						stop()
						e.sessionMu.Lock()
						e.controlCtx = t.Context()
						e.updateControlMapPathLocked(controlMapPath{connected: true, relay: "new session"})
						e.sessionMu.Unlock()
					}
					writer.Close()
				}
				<-done
				if tt.action == "replace" {
					if p := e.currentControlMapPath(); p.relay != "new session" {
						t.Fatalf("stale stream cleared new path: %+v", p)
					}
				} else if p := e.currentControlMapPath(); p.kind() != "disconnected" {
					t.Fatalf("closed stream still reported: %+v", p)
				}
				if health.failures != tt.fails || (tt.fails == 2) != time.Now().Before(health.preferUntil) {
					t.Fatalf("health %+v, want %d failures", health, tt.fails)
				}
			})
		})
	}
}
