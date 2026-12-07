package engine

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/state"
)

type controlMapPath struct {
	connected bool
	relay     string
}

func (p controlMapPath) kind() string {
	switch {
	case !p.connected:
		return "disconnected"
	case p.relay != "":
		return "relay"
	default:
		return "direct"
	}
}

func (e *Engine) currentControlMapPath() controlMapPath {
	e.ctrlMu.Lock()
	defer e.ctrlMu.Unlock()
	return e.controlConnectionStatus.live
}

func (e *Engine) setControlMapPath(session context.Context, path controlMapPath) {
	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	if e.controlCtx != session || session.Err() != nil {
		return
	}
	if path.connected && !e.isRunning() {
		path = controlMapPath{}
	}
	e.updateControlMapPathLocked(path)
}

// Caller holds sessionMu.
func (e *Engine) updateControlMapPathLocked(path controlMapPath) {
	e.ctrlMu.Lock()
	prev := e.controlConnectionStatus.live
	if prev != path {
		e.controlConnectionStatus.generation++
	}
	e.controlConnectionStatus.live = path
	e.ctrlMu.Unlock()
	if prev != path {
		e.requestImmediateHeartbeat()
	}
}

// The three traffic classes share HTTP connections, but a successful heartbeat
// says nothing about whether direct can sustain a long-lived map stream.
type controlPaths struct {
	live       controlMapPath
	generation uint64
	health     *controlHealthByRequest // Replaced on session change; in-flight outcomes retain the old counters.
}

type controlHealthByRequest struct{ stream, heartbeat, other controlRouteHealth }

type controlRouteHealth struct {
	failures    int
	preferUntil time.Time
}

type controlMapAttemptKey struct{}
type controlHeartbeatKey struct{}
type controlOriginKey struct{}

// Only the request goroutine reads/writes the attempt, after RoundTrip selects
// an actual connection (which need not be the one its DialContext opened).
type controlAttempt struct {
	health       *controlRouteHealth
	relayed      bool
	relay        string
	directFailed bool
}

func (e *Engine) startControlAttempt(req *http.Request, isMap bool) (*controlRouteHealth, bool) {
	e.ctrlMu.Lock()
	defer e.ctrlMu.Unlock()
	if e.controlConnectionStatus.health == nil {
		e.controlConnectionStatus.health = new(controlHealthByRequest)
	}
	health := e.controlConnectionStatus.health
	h := &health.other
	if isMap {
		h = &health.stream
	} else if req.Context().Value(controlHeartbeatKey{}) != nil {
		h = &health.heartbeat
	}
	return h, time.Now().Before(h.preferUntil)
}

func (e *Engine) recordDirectOutcome(h *controlRouteHealth, failed bool) {
	if h == nil { // Caller-supplied HTTP client owns its own routing.
		return
	}
	e.ctrlMu.Lock()
	defer e.ctrlMu.Unlock()
	if !failed {
		*h = controlRouteHealth{}
		return
	}
	h.failures = min(2, h.failures+1)
	if h.failures == 2 {
		h.preferUntil = time.Now().Add(controlRelayPreferTTL)
	}
}

type controlRelayConn struct {
	net.Conn
	relay string
}

type controlTransport struct {
	engine        *Engine
	direct, relay *http.Transport
}

func newControlTransport(e *Engine, direct *http.Transport) *controlTransport {
	relay := direct.Clone()
	relay.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		origin, _ := ctx.Value(controlOriginKey{}).(string)
		if origin == "" || origin != state.NormalizeServerOrigin(e.stateMgr.Get().ServerURL) {
			return nil, errors.New("control relay origin changed")
		}
		return e.dialControlViaRelay(ctx)
	}
	direct.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if ctx.Value(controlOriginKey{}) != nil {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, directControlDialTimeout)
			defer cancel()
		}
		return e.directControlDial(ctx, network, addr)
	}
	return &controlTransport{engine: e, direct: direct, relay: relay}
}

func (t *controlTransport) CloseIdleConnections() {
	t.direct.CloseIdleConnections()
	t.relay.CloseIdleConnections()
}

func (t *controlTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	origin := state.NormalizeServerOrigin(req.URL.Scheme + "://" + req.URL.Host)
	if origin == "" || origin != state.NormalizeServerOrigin(t.engine.stateMgr.Get().ServerURL) {
		return t.direct.RoundTrip(req)
	}
	req = req.WithContext(context.WithValue(req.Context(), controlOriginKey{}, origin))
	a, isMap := req.Context().Value(controlMapAttemptKey{}).(*controlAttempt)
	if !isMap {
		a = &controlAttempt{}
	}
	health, preferRelay := t.engine.startControlAttempt(req, isMap)
	a.health = health
	resp, gotConn, err := t.try(req, a, preferRelay)
	// Before GotConn no request bytes could have been sent. This includes TCP
	// and TLS setup failures; never replay a registration after losing a reply.
	if err != nil && !gotConn && req.Context().Err() == nil && (req.Body == nil || req.GetBody != nil) {
		firstErr := err
		if req.Body != nil {
			req = req.Clone(req.Context())
			req.Body, err = req.GetBody()
			if err != nil {
				return nil, err
			}
		}
		resp, _, err = t.try(req, a, !preferRelay)
		if err != nil && !preferRelay {
			err = firstErr
		}
	}
	if !isMap && req.Context().Err() == nil {
		if a.directFailed {
			t.engine.recordDirectOutcome(health, true)
		} else if !a.relayed && resp != nil {
			switch {
			case resp.StatusCode >= 500:
				t.engine.recordDirectOutcome(health, true)
			case resp.StatusCode >= 200 && resp.StatusCode < 300:
				t.engine.recordDirectOutcome(health, false)
			}
		}
	}
	return resp, err
}

func (t *controlTransport) try(req *http.Request, a *controlAttempt, viaRelay bool) (*http.Response, bool, error) {
	transport := t.direct
	if viaRelay {
		transport = t.relay
	}
	var acquired atomic.Pointer[httptrace.GotConnInfo]
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { acquired.Store(&info) }}
	resp, err := transport.RoundTrip(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
	a.relayed = viaRelay
	if err != nil && !viaRelay {
		a.directFailed = true
	}
	got := acquired.Load()
	if viaRelay && got != nil {
		conn := got.Conn
		if secured, ok := conn.(*tls.Conn); ok {
			conn = secured.NetConn()
		}
		if routed, ok := conn.(*controlRelayConn); ok {
			a.relay = routed.relay
		}
	}
	return resp, got != nil, err
}
