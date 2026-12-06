package client

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ackwrap/acktier/pkg/types"
)

func TestTransportListenersHY2DoesNotRequireUDP(t *testing.T) {
	cfg := NodeConfig{TUNMode: TUNMemory}
	cfg.SetTransportListeners(TransportListeners{HY2: "127.0.0.1:0"})
	node, err := NewNode(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	status := node.Status()
	if len(status.ActiveProtocols) != 1 || status.ActiveProtocols[types.ProtoHY2] == "" ||
		node.hub.HasProto(types.ProtoUDP) || len(status.TransportListenErrors) != 0 {
		t.Fatalf("expected only HY2 and no listener failures: %v %v", status.ActiveProtocols, status.TransportListenErrors)
	}
	cfg.DisableUDP = true
	legacy, err := NewNode(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close()
	if len(legacy.Status().ActiveProtocols) != 0 {
		t.Fatal("legacy DisableUDP must still disable HY2")
	}
}

func TestTransportListenerConflictReportsProtocol(t *testing.T) {
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	cfg := NodeConfig{TUNMode: TUNMemory}
	cfg.SetTransportListeners(TransportListeners{AnyTLS: held.Addr().String(), HY2: "127.0.0.1:0"})
	node, err := NewNode(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	status := node.Status()
	if !strings.Contains(status.TransportListenErrors[types.ProtoAnyTLS], held.Addr().String()) ||
		status.ActiveProtocols[types.ProtoAnyTLS] != "" || status.ActiveProtocols[types.ProtoHY2] == "" ||
		len(status.TransportListenErrors) != 1 {
		t.Fatalf("bad conflict report: %v %v", status.ActiveProtocols, status.TransportListenErrors)
	}
}

func TestSavedTransportListenersUseLegacyDefaultsUntilNextStart(t *testing.T) {
	cfg := DefaultNodeConfig(filepath.Join(t.TempDir(), "node.json"))
	cfg.TUNMode, cfg.UseSavedTransportListeners = TUNMemory, true
	cfg.EnableUPnP, cfg.EnableLANDiscovery, cfg.EnableNetMonitor = false, false, false
	node, err := NewNode(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	call := func(method string, settings *TransportListeners) *httptest.ResponseRecorder {
		t.Helper()
		var body []byte
		if settings != nil {
			body, _ = json.Marshal(settings)
		}
		r := httptest.NewRequest(method, "/local/v1/transport-listeners", bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+node.LocalAPIToken())
		w := httptest.NewRecorder()
		node.LocalAPIHandler().ServeHTTP(w, r)
		return w
	}
	var old TransportListeners
	w := call(http.MethodGet, nil)
	if err := json.Unmarshal(w.Body.Bytes(), &old); err != nil || w.Code != http.StatusOK || old != DefaultTransportListeners() {
		t.Fatalf("preference-less profile lost its defaults: %+v (%v)", old, err)
	}
	before := node.Status().ActiveProtocols
	if len(before) != 4 {
		t.Fatalf("legacy node did not enable all listeners: %v", before)
	}
	desired := TransportListeners{HY2: "127.0.0.1:0"}
	if w := call(http.MethodPut, &desired); w.Code != http.StatusOK {
		t.Fatalf("save listeners: %d %s", w.Code, w.Body.String())
	}
	invalid := TransportListeners{TCP: "127.0.0.1:65536"}
	if w := call(http.MethodPut, &invalid); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid address accepted: %d", w.Code)
	}
	if got := node.Status().ActiveProtocols; len(got) != 4 || got[types.ProtoHY2] != before[types.ProtoHY2] {
		t.Fatalf("saving unexpectedly changed the live sockets: %v", got)
	}
	// Rebind before contacting control, including when control is unavailable.
	wire := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer wire.Close()
	if _, err := node.Up(t.Context(), UpOptions{ServerURL: wire.URL}); err == nil {
		t.Fatal("test coordinator should reject registration")
	}
	onlyHY2 := func(node *Node) {
		t.Helper()
		status := node.Status()
		if len(status.ActiveProtocols) != 1 || status.ActiveProtocols[types.ProtoHY2] == "" ||
			len(status.TransportListenErrors) != 0 {
			t.Fatalf("expected saved HY2-only listeners: %v %v", status.ActiveProtocols, status.TransportListenErrors)
		}
	}
	onlyHY2(node)
	if err := node.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewNode(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	onlyHY2(restarted)
}

func TestApplyTransportListenersHotRebindsWithoutRestart(t *testing.T) {
	cfg := DefaultNodeConfig(filepath.Join(t.TempDir(), "node.json"))
	cfg.TUNMode, cfg.UseSavedTransportListeners = TUNMemory, true
	cfg.EnableUPnP, cfg.EnableLANDiscovery, cfg.EnableNetMonitor = false, false, false
	node, err := NewNode(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()

	desired := TransportListeners{HY2: "127.0.0.1:0", TCP: "127.0.0.1:0"}
	body, _ := json.Marshal(desired)
	r := httptest.NewRequest(http.MethodPut, "/local/v1/transport-listeners?apply=1", bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+node.LocalAPIToken())
	w := httptest.NewRecorder()
	node.LocalAPIHandler().ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("hot apply listeners failed: %d %s", w.Code, w.Body.String())
	}

	status := node.Status()
	if len(status.ActiveProtocols) != 2 ||
		status.ActiveProtocols[types.ProtoHY2] == "" ||
		status.ActiveProtocols[types.ProtoTCP] == "" ||
		len(status.TransportListenErrors) != 0 {
		t.Fatalf("expected live rebound HY2+TCP without restart, got %v errs=%v", status.ActiveProtocols, status.TransportListenErrors)
	}

	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	invalid := desired
	invalid.TCP = taken.Addr().String()
	body, _ = json.Marshal(invalid)
	r = httptest.NewRequest(http.MethodPut, "/local/v1/transport-listeners?apply=1", bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+node.LocalAPIToken())
	w = httptest.NewRecorder()
	node.LocalAPIHandler().ServeHTTP(w, r)
	saved, _ := node.eng.SavedTransportListeners()
	status = node.Status()
	if w.Code == http.StatusOK || saved != desired || status.ActiveProtocols[types.ProtoTCP] == "" || len(status.TransportListenErrors) > 0 {
		t.Fatalf("conflict did not restore previous listeners: HTTP %d, saved=%v, active=%v", w.Code, saved, status.ActiveProtocols)
	}
}

func TestHostManagedLiveListenersDoNotPersistInNodeProfile(t *testing.T) {
	cfg := DefaultNodeConfig(filepath.Join(t.TempDir(), "node.json"))
	cfg.TUNMode = TUNMemory
	cfg.UseSavedTransportListeners = false
	cfg.AllowLiveTransportListeners = true
	cfg.SetTransportListeners(TransportListeners{})
	node, err := NewNode(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	wanted := TransportListeners{TCP: "127.0.0.1:0"}
	if err := node.eng.ApplyTransportListeners(t.Context(), wanted); err != nil {
		t.Fatal(err)
	}
	configured, ok := node.eng.SavedTransportListeners()
	if !ok || configured != wanted || node.Status().ActiveProtocols[types.ProtoTCP] == "" || node.stateMgr.Get().TransportListeners != nil {
		t.Fatal("host-managed listeners must update live without writing the node profile")
	}
}
