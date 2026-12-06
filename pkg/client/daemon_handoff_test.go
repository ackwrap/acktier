package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ackwrap/acktier/pkg/types"
)

func TestShutdownDesktopForServiceChecksEnrollmentAndInstance(t *testing.T) {
	const center = "https://center.test"
	key := types.PublicKey{1}
	otherKey := types.PublicKey{2}
	for _, tc := range []struct {
		name     string
		pin      types.PublicKey
		service  bool
		replaced bool
	}{
		{name: "matching desktop", pin: key},
		{name: "different enrollment", pin: otherKey},
		{name: "system service", pin: key, service: true},
		{name: "replaced desktop daemon", pin: key, replaced: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shutdown := make(chan string, 1)
			mux := http.NewServeMux()
			mux.HandleFunc("GET /local/v1/daemon", func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"instanceId": "desktop-instance", "systemService": tc.service})
			})
			mux.HandleFunc("GET /local/v1/status", func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(StatusResponse{ServerURL: center, SelfNodePublicKey: key.String()})
			})
			mux.HandleFunc("POST /local/v1/shutdown", func(w http.ResponseWriter, r *http.Request) {
				shutdown <- r.URL.Query().Get("instance")
				w.WriteHeader(http.StatusNoContent)
			})
			server := httptest.NewServer(mux)
			defer server.Close()
			instanceID := "desktop-instance"
			if tc.replaced {
				instanceID = "previous-instance"
			}
			err := NewDaemonClient(server.URL, nil).ShutdownDesktopForService(context.Background(), instanceID, center, tc.pin)
			if tc.pin != key || tc.service || tc.replaced {
				if err == nil || len(shutdown) != 0 {
					t.Fatalf("disallowed handoff: err=%v, shutdowns=%d", err, len(shutdown))
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			select {
			case id := <-shutdown:
				if id != "desktop-instance" {
					t.Fatalf("shutdown targeted instance %q", id)
				}
			default:
				t.Fatal("no shutdown requested")
			}
		})
	}
}
