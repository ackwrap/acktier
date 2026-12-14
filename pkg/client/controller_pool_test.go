package client

import (
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type callerPool struct {
	http.Transport
	closed bool
}

func (p *callerPool) CloseIdleConnections() { p.closed = true }

func TestControllerPoolOwnership(t *testing.T) {
	external := new(callerPool)
	injected := NewControllerClient("", "", nil, &http.Client{Transport: external})
	injected.CloseIdleConnections()
	if external.closed {
		t.Fatal("closed caller's shared pool")
	}
	c := NewTrustedNodeClient("", "", nil, nil)
	if c.httpCli.Transport.(*http.Transport).IdleConnTimeout <= 0 {
		t.Fatal("unbounded default idle lifetime")
	}
	closed := make(chan struct{}, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			select {
			case closed <- struct{}{}:
			default:
			}
		}
	}
	server.StartTLS()
	defer server.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := c.ConfigureTLS(ca); err != nil {
		t.Fatal(err)
	}
	if c.httpCli.Transport.(*http.Transport).IdleConnTimeout <= 0 {
		t.Fatal("unbounded custom CA idle lifetime")
	}
	response, err := c.httpCli.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	response.Body.Close()
	c.CloseIdleConnections()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("idle TLS connection survived cleanup")
	}
}
