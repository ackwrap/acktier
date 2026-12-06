package main

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"sync/atomic"

	"github.com/ackwrap/acktier/internal/daemon/localapi"
)

func withDaemonLifecycle(next http.Handler, token string, requests chan<- bool, asService bool, options *desktopRuntimeOptions, restartError string) http.Handler {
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
			"systemService": asService,
			"restartError":  restartError,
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
			if restart {
				var req localapi.RestartRequest
				raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2*maxDesktopOptionsBytes))
				if err != nil || (len(raw) != 0 && json.Unmarshal(raw, &req) != nil) {
					pending.Store(false)
					http.Error(w, "invalid restart request", http.StatusBadRequest)
					return
				}
				if asService || req.Options != "" {
					if token == "" || !hmac.Equal([]byte(req.Proof), []byte(localapi.RestartProof(token, instanceID, req.Options))) {
						pending.Store(false)
						http.Error(w, "restart requires the local enrollment credential", http.StatusForbidden)
						return
					}
				}
				if err := options.prepareRestart(req.Options); err != nil {
					pending.Store(false)
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
			}
			w.WriteHeader(http.StatusNoContent)
			// Normal shutdown closes watch streams and the LocalAPI connection.
			_ = http.NewResponseController(w).Flush()
			requests <- restart
		})
	}
	if !asService {
		mux.HandleFunc("POST /local/v1/shutdown", change(false))
	}
	mux.HandleFunc("POST /local/v1/restart", change(true))
	mux.Handle("/", next)
	return mux
}
