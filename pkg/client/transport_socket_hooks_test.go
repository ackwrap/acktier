package client

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestDirectTransportSocketHooks(t *testing.T) {
	const requestedListen = "0.0.0.0:0"
	const loopback = "127.0.0.1:0"
	const payload = "socket hooks"
	type socketCall struct{ operation, network, address string }
	for _, tc := range []struct {
		protocol types.TransportProto
		network  string
		want     TransportListeners
	}{
		{types.ProtoUDP, "udp", TransportListeners{UDP: requestedListen}},
		{types.ProtoHY2, "udp", TransportListeners{HY2: requestedListen}},
		{types.ProtoAnyTLS, "tcp", TransportListeners{AnyTLS: requestedListen}},
		{types.ProtoTCP, "tcp", TransportListeners{TCP: requestedListen}},
	} {
		t.Run(string(tc.protocol), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			type receivedPacket struct {
				payload string
				from    types.Endpoint
			}
			received := make(chan receivedPacket, 1)
			peer := listenSocketHookPeer(t, tc.protocol, func(pkt []byte, from types.Endpoint) {
				received <- receivedPacket{string(pkt), from}
			})

			var calls []socketCall
			var localAddr string
			dialRefused := errors.New("host refused to open socket")
			failDial := false
			cfg := NodeConfig{TUNMode: TUNCustom, CustomTUN: tun.NewMemoryDevice("socket-hook-test", tun.DefaultMTU)}
			cfg.SetTransportListeners(tc.want)
			cfg.Listen = func(network, address string) (net.Listener, error) {
				calls = append(calls, socketCall{"Listen", network, address})
				ln, err := net.Listen(network, loopback)
				if err == nil {
					localAddr = ln.Addr().String()
				}
				return ln, err
			}
			cfg.ListenPacket = func(network, address string) (net.PacketConn, error) {
				calls = append(calls, socketCall{"ListenPacket", network, address})
				conn, err := net.ListenPacket(network, loopback)
				if err == nil {
					localAddr = conn.LocalAddr().String()
				}
				return conn, err
			}
			cfg.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				calls = append(calls, socketCall{"DialContext", network, address})
				if failDial {
					return nil, dialRefused
				}
				return (&net.Dialer{}).DialContext(ctx, network, peer.LocalAddr())
			}
			node, err := NewNode(cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = node.Close() })

			listenOp := "Listen"
			if tc.network == "udp" {
				listenOp = "ListenPacket"
			}
			wantCalls := []socketCall{{listenOp, tc.network, requestedListen}}
			status := node.Status()
			driver := node.hub.Driver(tc.protocol)
			if driver == nil || driver.LocalAddr() != localAddr || status.ActiveProtocols[tc.protocol] == "" || len(status.ActiveProtocols) != 1 {
				t.Fatalf("want only the injected %s listener %q; active: %v, errors: %v",
					tc.protocol, localAddr, status.ActiveProtocols, status.TransportListenErrors)
			}

			endpoint := types.Endpoint{Proto: tc.protocol, Addr: peer.LocalAddr()}
			if tc.protocol != types.ProtoUDP {
				// The requested endpoint isn't bound. Only the hook redirects
				// the connection to the actual peer listener.
				endpoint.Addr = loopback
			}
			for range 2 {
				if err := node.hub.Send(ctx, endpoint, []byte(payload)); err != nil {
					t.Fatalf("send over injected socket: %v", err)
				}
				select {
				case packet := <-received:
					if packet.payload != payload || packet.from.Proto != tc.protocol {
						t.Fatalf("unexpected packet: %+v", packet)
					}
					if tc.protocol == types.ProtoUDP && packet.from.Addr != localAddr {
						t.Fatalf("UDP sent from %s, want listener socket %s", packet.from.Addr, localAddr)
					}
				case <-ctx.Done():
					t.Fatalf("peer did not receive the packet: %v", ctx.Err())
				}
				node.hub.ResetConnections()
			}
			if tc.protocol != types.ProtoUDP {
				failDial = true
				err := node.hub.Send(ctx, endpoint, []byte(payload))
				if !errors.Is(err, dialRefused) || !strings.Contains(err.Error(), string(tc.protocol)+" dial") {
					t.Fatalf("expected %s dial error from host with no fallback, got %v", tc.protocol, err)
				}
				for range 3 {
					wantCalls = append(wantCalls, socketCall{"DialContext", tc.network, loopback})
				}
			}
			if !slices.Equal(calls, wantCalls) {
				t.Fatalf("socket calls = %v, want %v", calls, wantCalls)
			}
		})
	}
}

func listenSocketHookPeer(t *testing.T, proto types.TransportProto, onRecv transport.PacketHandler) transport.Driver {
	t.Helper()
	const loopback = "127.0.0.1:0"
	var driver transport.Driver
	if proto.UsesUDP() {
		conn, err := net.ListenPacket("udp", loopback)
		if err != nil {
			t.Fatal(err)
		}
		if proto == types.ProtoUDP {
			driver = transport.NewUDPDriver(conn, onRecv)
		} else {
			driver, err = transport.NewHY2Driver(conn, nil, onRecv)
			if err != nil {
				_ = conn.Close()
				t.Fatal(err)
			}
		}
	} else {
		ln, err := net.Listen("tcp", loopback)
		if err != nil {
			t.Fatal(err)
		}
		if proto == types.ProtoTCP {
			driver = transport.NewTCPDriver(ln, nil, onRecv)
		} else {
			driver, err = transport.NewAnyTLSDriver(ln, nil, onRecv)
			if err != nil {
				_ = ln.Close()
				t.Fatal(err)
			}
		}
	}
	t.Cleanup(func() { _ = driver.Close() })
	return driver
}

func TestDirectTransportSocketHooksOnRebind(t *testing.T) {
	const loopback = "127.0.0.1:0"
	const tcpAddr = "0.0.0.0:0"
	const anyTLSAddr = "localhost:0"
	bindErr := errors.New("host bind: address already in use")
	failTCP := true
	var streamBinds, packetBinds []string
	cfg := NodeConfig{TUNMode: TUNCustom, CustomTUN: tun.NewMemoryDevice("socket-rebind-test", tun.DefaultMTU)}
	cfg.SetTransportListeners(TransportListeners{UDP: loopback, HY2: loopback, AnyTLS: loopback, TCP: loopback})
	cfg.Listen = func(network, address string) (net.Listener, error) {
		streamBinds = append(streamBinds, address)
		if failTCP && address == tcpAddr {
			return nil, bindErr
		}
		return net.Listen(network, loopback)
	}
	cfg.ListenPacket = func(network, address string) (net.PacketConn, error) {
		packetBinds = append(packetBinds, address)
		return net.ListenPacket(network, address)
	}
	node, err := NewNode(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	initial := node.Status()
	if len(initial.ActiveProtocols) != 4 {
		t.Fatalf("initial listeners: %v, errors: %v", initial.ActiveProtocols, initial.TransportListenErrors)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	desired := TransportListeners{UDP: loopback, AnyTLS: anyTLSAddr, TCP: tcpAddr}
	rebind := func() StatusResponse {
		t.Helper()
		_, err := node.Up(t.Context(), UpOptions{ServerURL: server.URL, TransportListeners: &desired})
		if err == nil {
			t.Fatal("test coordinator should reject registration")
		}
		return node.Status()
	}
	status := rebind()
	if len(status.ActiveProtocols) != 2 || status.ActiveProtocols[types.ProtoUDP] != initial.ActiveProtocols[types.ProtoUDP] ||
		status.ActiveProtocols[types.ProtoAnyTLS] == "" || node.hub.HasProto(types.ProtoHY2) || node.hub.HasProto(types.ProtoTCP) {
		t.Fatalf("expected unchanged UDP, disabled HY2 and failed TCP: %v, errors: %v", status.ActiveProtocols, status.TransportListenErrors)
	}
	if len(status.TransportListenErrors) != 1 || !strings.Contains(status.TransportListenErrors[types.ProtoTCP], bindErr.Error()) {
		t.Fatalf("expected only the host's TCP bind error: %v", status.TransportListenErrors)
	}
	failTCP = false
	status = rebind()
	if len(status.ActiveProtocols) != 3 || status.ActiveProtocols[types.ProtoTCP] == "" || len(status.TransportListenErrors) != 0 {
		t.Fatalf("expected TCP retry to clear the bind error: %v, errors: %v", status.ActiveProtocols, status.TransportListenErrors)
	}
	if !slices.Equal(streamBinds, []string{loopback, loopback, tcpAddr, anyTLSAddr, tcpAddr}) ||
		!slices.Equal(packetBinds, []string{loopback, loopback}) {
		t.Fatalf("unexpected hosted binds: TCP %v, UDP %v", streamBinds, packetBinds)
	}
}

func TestCustomUDPConnTakesPrecedenceOverListenPacket(t *testing.T) {
	const loopback = "127.0.0.1:0"
	custom, err := net.ListenPacket("udp", loopback)
	if err != nil {
		t.Fatal(err)
	}
	defer custom.Close()

	var calls int
	var hy2Addr string
	cfg := NodeConfig{TUNMode: TUNMemory, CustomUDPConn: custom}
	cfg.SetTransportListeners(TransportListeners{UDP: loopback, HY2: loopback})
	cfg.ListenPacket = func(network, address string) (net.PacketConn, error) {
		calls++
		conn, err := net.ListenPacket(network, address)
		if err == nil {
			hy2Addr = conn.LocalAddr().String()
		}
		return conn, err
	}
	node, err := NewNode(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	status := node.Status()
	udp := node.hub.Driver(types.ProtoUDP)
	hy2 := node.hub.Driver(types.ProtoHY2)
	if calls != 1 || udp == nil || udp.LocalAddr() != custom.LocalAddr().String() ||
		hy2 == nil || hy2.LocalAddr() != hy2Addr {
		t.Fatalf("expected CustomUDPConn for UDP and ListenPacket only for HY2: calls=%d, active=%v, errors=%v",
			calls, status.ActiveProtocols, status.TransportListenErrors)
	}
}

func TestPeerDialDoesNotInterceptCenterRegistration(t *testing.T) {
	var requests atomic.Int32
	center := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/node/register" {
			requests.Add(1)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer center.Close()
	cfg := NodeConfig{TUNMode: TUNMemory}
	cfg.SetTransportListeners(TransportListeners{UDP: "127.0.0.1:0"})
	cfg.DialContext = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("peer sockets only")
	}
	node, err := NewNode(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	if _, err := node.Up(t.Context(), UpOptions{ServerURL: center.URL}); err == nil || requests.Load() == 0 {
		t.Fatalf("expected rejection from center, received %d requests, err=%v", requests.Load(), err)
	}
}

func TestControlDialOpensDecentralizedRendezvous(t *testing.T) {
	var controlDials atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	cfg := DefaultNodeConfig(t.TempDir() + "/p2p-node.json")
	cfg.TUNMode = TUNMemory
	cfg.EnableUPnP = false
	cfg.EnableLANDiscovery = false
	cfg.SetTransportListeners(TransportListeners{UDP: "127.0.0.1:0"})
	cfg.ControlDial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != ln.Addr().String() {
			return nil, errors.New("unexpected broker address")
		}
		controlDials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}

	node, err := NewNode(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()

	_, _ = node.InitDecentralized(t.Context(), DecentralizedInitRequest{
		Hostname: "mobile-admin",
		Relays:   []string{"ws://" + ln.Addr().String() + "/mqtt"},
	})
	if controlDials.Load() == 0 {
		t.Fatal("expected decentralized rendezvous broker dial to use NodeConfig.ControlDial")
	}
}
