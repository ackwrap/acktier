package engine

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestHeartbeatFollowsAcknowledgedMapSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newRelayTestEngine(t, &scriptedRelayDriver{})
		lease := time.Now().Add(time.Hour)
		e.controlUntil.Store(&lease)
		posts := make(chan types.HeartbeatRequest, 64)
		var status atomic.Int32
		status.Store(http.StatusNoContent)
		e.httpClient = &http.Client{Transport: controlRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			var hb types.HeartbeatRequest
			if r.URL.Path != "/api/v1/node/heartbeat" {
				t.Errorf("unexpected URL: %s", r.URL)
			}
			if err := json.NewDecoder(r.Body).Decode(&hb); err != nil {
				t.Error(err)
			}
			code := int(status.Load())
			posts <- hb
			return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(""))}, nil
		})}
		ctx, cancel := context.WithCancel(t.Context())
		defer func() { cancel(); synctest.Wait() }()
		e.updateControlMapPathLocked(controlMapPath{connected: true})
		go e.maintenanceLoop(ctx, "http://127.0.0.1", "token")
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		if len(posts) != 3 || (<-posts).Links == nil || (<-posts).Links != nil || (<-posts).Links != nil {
			t.Fatalf("healthy stream: %d POSTs, expected full + two light", len(posts))
		}
		if err := e.stateMgr.Update(func(cfg *state.ConfigState) {
			cfg.AdvertisedRoutes = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
		}); err != nil {
			t.Fatal(err)
		}
		status.Store(http.StatusServiceUnavailable)
		e.requestImmediateHeartbeat()
		time.Sleep(50 * time.Millisecond)
		synctest.Wait()
		if len(posts) != 1 || len((<-posts).AdvertisedRoutes) != 1 {
			t.Fatal("changed routes missed event deadline")
		}
		status.Store(http.StatusOK)
		time.Sleep(15 * time.Second)
		synctest.Wait()
		if len(posts) != 1 || (<-posts).Links == nil {
			t.Fatal("failed POST was acknowledged")
		}
		e.updateControlMapPathLocked(controlMapPath{})
		time.Sleep(50 * time.Millisecond)
		synctest.Wait()
		if len(posts) != 1 || (<-posts).ControlMapPath != "disconnected" {
			t.Fatal("disconnect did not trigger a heartbeat")
		}
		for i := 0; i < 3; i++ {
			time.Sleep(15 * time.Second)
			synctest.Wait()
			if len(posts) != 1 || (<-posts).ControlMapPath != "disconnected" {
				t.Fatalf("disconnected tick %d: posts=%d", i, len(posts))
			}
		}
		e.updateControlMapPathLocked(controlMapPath{connected: true})
		time.Sleep(50 * time.Millisecond)
		synctest.Wait()
		if len(posts) != 1 || (<-posts).Links == nil {
			t.Fatal("new stream inherited old baseline")
		}
	})
}
