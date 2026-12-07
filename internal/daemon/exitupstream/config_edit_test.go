package exitupstream

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestEditFromRedactedStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("token") != "feed-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"entries":[{"socks5_url":"socks5://localhost:1089","exit_ip":"192.0.2.1"}]}`)
	}))
	defer server.Close()
	m := NewManager(nil, server.Client())
	defer m.Close()
	url := server.URL + "/proxies.json?token=feed-secret"
	proxies := []string{"socks5://alice:first@localhost:1080", "socks5://bob:second@localhost:1080"}
	st, err := m.Configure(t.Context(), Config{Sub2ProxyURL: url, Proxies: proxies})
	if err != nil || strings.Contains(st.Sub2ProxyURL, "feed-secret") || st.Sub2ProxyURL == "" {
		t.Fatal("missing or unredacted subscription status", err)
	}
	st, err = m.Configure(t.Context(), Config{Sub2ProxyURL: st.Sub2ProxyURL, Proxies: st.Proxies, Mode: ModePerFlow})
	if err != nil || st.ActiveExitIP != "" || st.ActiveProxy != "" || st.ActiveCountry != "" {
		t.Fatalf("edit failed or per-flow status identifies a fixed exit: %+v, %v", st, err)
	}
	if cfg := m.Config(); cfg.Sub2ProxyURL != url || !slices.Equal(cfg.Proxies, proxies) {
		t.Fatal("round trip lost saved credentials")
	}
	if _, err := m.Rotate(t.Context()); err == nil {
		t.Fatal("per-flow rotation reported success")
	}
	if _, err := m.Configure(t.Context(), Config{Proxies: st.Proxies[:1]}); err == nil {
		t.Fatal("ambiguous masked proxy accepted")
	}
	_, err = m.Configure(t.Context(), Config{Sub2ProxyURL: server.URL + "/proxies.json?token=wrong-secret"})
	if err == nil || strings.Contains(err.Error(), "wrong-secret") {
		t.Fatal("failed request did not redact the query")
	}
}
