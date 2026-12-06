package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/localapi"
	"github.com/ackwrap/acktier/pkg/client"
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
				withDaemonLifecycle(http.NotFoundHandler(), "local-token", requests, false, &desktopRuntimeOptions{}, "").ServeHTTP(rec, req)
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

func TestServiceRestartValidatesCredentialAndOptionsBeforeStopping(t *testing.T) {
	requests := make(chan bool, 1)
	handler := withDaemonLifecycle(http.NotFoundHandler(), "local-token", requests, true, &desktopRuntimeOptions{path: filepath.Join(t.TempDir(), "state")}, "")
	get := httptest.NewRequest(http.MethodGet, "/local/v1/daemon", nil)
	get = get.WithContext(localapi.WithIPCTrustedConn(get.Context()))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, get)
	var instance struct {
		ID string `json:"instanceId"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &instance); err != nil || instance.ID == "" {
		t.Fatal("missing daemon instance")
	}
	for _, tc := range []struct {
		action, token, options string
		want                   int
	}{
		{"shutdown", "", "", http.StatusNotFound},
		{"restart", "wrong", "", http.StatusForbidden},
		{"restart", "local-token", `{"state":"different"}`, http.StatusBadRequest},
		{"restart", "local-token", `{"mtu":"1400"}`, http.StatusNoContent},
	} {
		data, err := json.Marshal(localapi.RestartRequest{Proof: localapi.RestartProof(tc.token, instance.ID, tc.options), Options: tc.options})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/local/v1/"+tc.action, strings.NewReader(string(data)))
		req = req.WithContext(localapi.WithIPCTrustedConn(req.Context()))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tc.want || (len(requests) != 0) != (tc.want == http.StatusNoContent) {
			t.Fatalf("%s: HTTP %d, queued %d, want HTTP %d", tc.action, rec.Code, len(requests), tc.want)
		}
	}
}

func TestDaemonLifecycleRejectsAnInstanceChangeDuringHandoff(t *testing.T) {
	get := httptest.NewRequest(http.MethodGet, "/local/v1/daemon", nil)
	get = get.WithContext(localapi.WithIPCTrustedConn(get.Context()))
	old := httptest.NewRecorder()
	withDaemonLifecycle(http.NotFoundHandler(), "local-token", make(chan bool, 1), false, &desktopRuntimeOptions{}, "").ServeHTTP(old, get)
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
	withDaemonLifecycle(http.NotFoundHandler(), "local-token", requests, false, &desktopRuntimeOptions{}, "").ServeHTTP(rec, shutdown)
	if rec.Code != http.StatusConflict || len(requests) != 0 {
		t.Fatalf("changed instance: HTTP %d, queued shutdowns %d", rec.Code, len(requests))
	}
}

func TestDesktopRuntimeOptionsSaveLivePersistsUPnPAndLANDiscovery(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	if err := writeDesktopOptions(statePath, `{"upnp":"true","lan-discovery":"true"}`); err != nil {
		t.Fatalf("seed desktop options: %v", err)
	}
	opts := &desktopRuntimeOptions{path: statePath}
	upnpOff := false
	lanOff := false
	if err := opts.saveLive(client.RuntimeConfigUpdate{
		EnableUPnP:         &upnpOff,
		EnableLANDiscovery: &lanOff,
	}); err != nil {
		t.Fatalf("saveLive: %v", err)
	}
	raw, err := os.ReadFile(desktopOptionsPath(statePath))
	if err != nil {
		t.Fatalf("read saved desktop options: %v", err)
	}
	var got map[string]string
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("decode saved desktop options: %v", err)
	}
	if got["upnp"] != "false" || got["lan-discovery"] != "false" {
		t.Fatalf("got upnp=%q lan-discovery=%q; want false/false", got["upnp"], got["lan-discovery"])
	}
}
