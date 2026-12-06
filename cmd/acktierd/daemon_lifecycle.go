package main

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"os"
	"sync/atomic"

	"github.com/ackwrap/acktier/internal/daemon/localapi"
)

// A nil requests channel leaves process control to the OS service manager.
func withDaemonLifecycle(next http.Handler, token string, requests chan<- bool) http.Handler {
	mux := http.NewServeMux()
	instanceID := rand.Text()
	var pending atomic.Bool
	localOnly := func(fn http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !localapi.IsIPCTrustedRequest(r) && !isLoopbackAddr(r.RemoteAddr) {
				http.Error(w, "daemon control requires a local connection", http.StatusForbidden)
				return
			}
			if !localapi.IsAuthorizedRequest(r, token) {
				http.Error(w, "unauthorized LocalAPI request", http.StatusUnauthorized)
				return
			}
			fn(w, r)
		}
	}
	mux.HandleFunc("GET /local/v1/daemon", localOnly(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"instanceId":    instanceID,
			"systemService": requests == nil,
			"pid":           os.Getpid(),
		})
	}))
	change := func(restart bool) http.HandlerFunc {
		return localOnly(func(w http.ResponseWriter, r *http.Request) {
			if expected := r.URL.Query().Get("instance"); expected != "" && expected != instanceID {
				http.Error(w, "the daemon instance changed", http.StatusConflict)
				return
			}
			if !pending.CompareAndSwap(false, true) {
				http.Error(w, "daemon is already stopping", http.StatusConflict)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			// Normal shutdown closes watch streams and the LocalAPI connection.
			_ = http.NewResponseController(w).Flush()
			requests <- restart
		})
	}
	if requests != nil {
		mux.HandleFunc("POST /local/v1/shutdown", change(false))
		mux.HandleFunc("POST /local/v1/restart", change(true))
	}
	mux.Handle("/", next)
	return mux
}
