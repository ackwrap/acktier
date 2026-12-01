package control

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestMapStreamPerNodeReplacementAndGlobalCap(t *testing.T) {
	st, err := store.NewFileStore("")
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust := owner.NewTrust(pub, 1)
	if err := st.ConfigureOwner(trust); err != nil {
		t.Fatal(err)
	}
	pak, err := st.CreatePreAuthKey("test", true, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer(Config{RequireOwner: true}, st)
	srv.maxMapStreams = 2
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	registerPending := func(name string) (types.PublicKey, string) {
		t.Helper()
		mk, err := types.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		nk, err := types.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(types.RegisterRequest{
			MachineKey:     mk.Public(),
			NodeKey:        nk.Public(),
			Hostname:       name,
			AuthKey:        pak.Key,
			OwnerNetworkID: trust.NetworkID(),
		})
		resp, err := http.Post(ts.URL+"/api/v1/node/register", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("register %s status = %d", name, resp.StatusCode)
		}
		var rr types.RegisterResponse
		if err := json.NewDecoder(resp.Body).Decode(&rr); err != nil {
			t.Fatal(err)
		}
		return nk.Public(), rr.NodeToken
	}

	openStream := func(ctx context.Context, key types.PublicKey, tok string) (*http.Response, error) {
		q := url.Values{}
		q.Set("nodeKey", key.String())
		q.Set("ownerNetworkId", trust.NetworkID())
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/node/map/stream?"+q.Encode(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		return http.DefaultClient.Do(req)
	}

	readFirstEvent := func(resp *http.Response) {
		t.Helper()
		br := bufio.NewReader(resp.Body)
		if _, err := br.ReadBytes('\n'); err != nil {
			t.Fatalf("read initial stream event: %v", err)
		}
	}

	// Node 1 (pending approval!) opens stream A, then opens stream B with the same token.
	key1, tok1 := registerPending("pending-1")
	ctx1A, cancel1A := context.WithCancel(context.Background())
	defer cancel1A()
	resp1A, err := openStream(ctx1A, key1, tok1)
	if err != nil {
		t.Fatal(err)
	}
	defer resp1A.Body.Close()
	if resp1A.StatusCode != http.StatusOK {
		t.Fatalf("stream 1A status = %d", resp1A.StatusCode)
	}
	readFirstEvent(resp1A)

	ctx1B, cancel1B := context.WithCancel(context.Background())
	defer cancel1B()
	resp1B, err := openStream(ctx1B, key1, tok1)
	if err != nil {
		t.Fatal(err)
	}
	defer resp1B.Body.Close()
	if resp1B.StatusCode != http.StatusOK {
		t.Fatalf("stream 1B status = %d", resp1B.StatusCode)
	}
	readFirstEvent(resp1B)

	// Stream 1A must be closed by the server after replacement.
	eofCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 64)
		for {
			_, err := resp1A.Body.Read(buf)
			if err != nil {
				eofCh <- err
				return
			}
		}
	}()
	select {
	case <-eofCh:
	case <-time.After(2 * time.Second):
		t.Fatal("superseded stream 1A was not closed by server")
	}

	srv.subMu.RLock()
	activeSubs := len(srv.subscribers)
	srv.subMu.RUnlock()
	if activeSubs != 1 {
		t.Fatalf("active streams after replacement = %d, want 1", activeSubs)
	}

	// Node 2 fills the 2nd global slot.
	key2, tok2 := registerPending("pending-2")
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	resp2, err := openStream(ctx2, key2, tok2)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("stream 2 status = %d", resp2.StatusCode)
	}
	readFirstEvent(resp2)

	// Node 3 exceeds global stream limit (2) and must get 503.
	key3, tok3 := registerPending("pending-3")
	ctx3, cancel3 := context.WithCancel(context.Background())
	defer cancel3()
	resp3, err := openStream(ctx3, key3, tok3)
	if err != nil {
		t.Fatal(err)
	}
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("stream 3 status = %d, want 503 Service Unavailable", resp3.StatusCode)
	}

	// Node 1 reconnecting while global cap is full MUST still succeed by replacing its own stream.
	ctx1C, cancel1C := context.WithCancel(context.Background())
	defer cancel1C()
	resp1C, err := openStream(ctx1C, key1, tok1)
	if err != nil {
		t.Fatal(err)
	}
	defer resp1C.Body.Close()
	if resp1C.StatusCode != http.StatusOK {
		t.Fatalf("stream 1C self-replacement at global cap status = %d, want 200", resp1C.StatusCode)
	}
	readFirstEvent(resp1C)
}
