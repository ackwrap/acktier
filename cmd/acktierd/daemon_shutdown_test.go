package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/localapi"
)

func TestDaemonLifecycleRequiresLocalAuthentication(t *testing.T) {
	tests := []struct {
		name, method, remote, token, origin string
		ipc                                 bool
		want                                int
	}{
		{name: "no token", method: "POST", remote: "127.0.0.1:8000", want: http.StatusUnauthorized},
		{name: "remote token", method: "POST", remote: "192.0.2.10:8000", token: "local-token", want: http.StatusForbidden},
		{name: "browser request", method: "POST", remote: "127.0.0.1:8000", token: "local-token", origin: "https://example.test", want: http.StatusUnauthorized},
		{name: "read request", method: "GET", remote: "127.0.0.1:8000", token: "local-token", want: http.StatusNotFound},
		{name: "loopback token", method: "POST", remote: "[::1]:8000", token: "local-token", want: http.StatusNoContent},
		{name: "trusted IPC", method: "POST", ipc: true, want: http.StatusNoContent},
	}
	for _, action := range []string{"shutdown", "restart"} {
		for _, tt := range tests {
			t.Run(action+"/"+tt.name, func(t *testing.T) {
				req := httptest.NewRequest(tt.method, "/local/v1/"+action, nil)
				req.RemoteAddr = tt.remote
				if tt.token != "" {
					req.Header.Set("Authorization", "Bearer "+tt.token)
				}
				if tt.origin != "" {
					req.Header.Set("Origin", tt.origin)
				}
				if tt.ipc {
					req = req.WithContext(localapi.WithIPCTrustedConn(req.Context()))
				}
				requests := make(chan bool, 1)
				rec := httptest.NewRecorder()
				withDaemonLifecycle(http.NotFoundHandler(), "local-token", requests).ServeHTTP(rec, req)
				if rec.Code != tt.want {
					t.Fatalf("HTTP %d; want %d", rec.Code, tt.want)
				}
				select {
				case restart := <-requests:
					if tt.want != http.StatusNoContent || restart != (action == "restart") || !rec.Flushed {
						t.Fatalf("unexpected lifecycle request (restart=%t, flushed=%t)", restart, rec.Flushed)
					}
				default:
					if tt.want == http.StatusNoContent {
						t.Fatal("no lifecycle request")
					}
				}
			})
		}
	}
}

func TestDaemonLifecycleLeavesSystemServiceUnderOSControl(t *testing.T) {
	handler := withDaemonLifecycle(http.NotFoundHandler(), "local-token", nil)
	for _, action := range []string{"shutdown", "restart"} {
		req := httptest.NewRequest(http.MethodPost, "/local/v1/"+action, nil)
		req = req.WithContext(localapi.WithIPCTrustedConn(req.Context()))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s returned HTTP %d; want 404", action, rec.Code)
		}
	}
}

func TestDaemonLifecycleRejectsAnInstanceChangeDuringHandoff(t *testing.T) {
	get := httptest.NewRequest(http.MethodGet, "/local/v1/daemon", nil)
	get = get.WithContext(localapi.WithIPCTrustedConn(get.Context()))
	old := httptest.NewRecorder()
	withDaemonLifecycle(http.NotFoundHandler(), "local-token", make(chan bool, 1)).ServeHTTP(old, get)
	var instance struct {
		ID string `json:"instanceId"`
	}
	if err := json.Unmarshal(old.Body.Bytes(), &instance); err != nil || instance.ID == "" {
		t.Fatalf("read first daemon instance: %v (%s)", err, old.Body)
	}
	requests := make(chan bool, 1)
	shutdown := httptest.NewRequest(http.MethodPost, "/local/v1/shutdown?instance="+instance.ID, nil)
	shutdown = shutdown.WithContext(localapi.WithIPCTrustedConn(shutdown.Context()))
	rec := httptest.NewRecorder()
	withDaemonLifecycle(http.NotFoundHandler(), "local-token", requests).ServeHTTP(rec, shutdown)
	if rec.Code != http.StatusConflict || len(requests) != 0 {
		t.Fatalf("changed instance: HTTP %d, queued shutdowns %d", rec.Code, len(requests))
	}
}
