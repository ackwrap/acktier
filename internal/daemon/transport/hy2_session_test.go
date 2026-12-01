package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/third_party/quic-go"
	"github.com/ackwrap/acktier/third_party/quic-go/http3"
)

func TestHY2PeerOnly(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	driver, err := NewHY2Driver(socket, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer driver.Close()

	conn, err := quic.DialAddr(ctx, driver.LocalAddr(), &tls.Config{
		ServerName:         hy2Authority,
		NextProtos:         []string{http3.NextProtoH3},
		InsecureSkipVerify: true,
	}, hy2QUICConfig(false))
	if err != nil {
		t.Fatal(err)
	}
	defer closeHY2Session(conn)
	open := func(target string) *quic.Stream {
		t.Helper()
		stream, err := conn.OpenStreamSync(ctx)
		if err != nil {
			t.Fatal(err)
		}
		deadline, _ := ctx.Deadline()
		_ = stream.SetDeadline(deadline)
		if err := writeHY2Request(stream, target); err != nil {
			t.Fatal(err)
		}
		return stream
	}
	if err := readHY2Response(open(peerCarrierService)); err == nil {
		t.Fatal("unauthorized peer stream was accepted")
	} else {
		var reset *quic.StreamError
		if !errors.As(err, &reset) {
			t.Fatalf("expected an unauthorized stream reset, got %v", err)
		}
	}

	h3 := (&http3.Transport{}).NewClientConn(conn)
	for _, auth := range []struct {
		token string
		code  int
	}{{"invalid", http.StatusNotFound}, {peerCarrierAuth, hy2AuthStatus}, {peerCarrierAuth, hy2AuthStatus}} {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, hy2AuthURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(hy2AuthHeader, auth.token)
		resp, err := h3.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != auth.code {
			t.Fatalf("HY2 auth status %d, want %d", resp.StatusCode, auth.code)
		}
		if auth.code == hy2AuthStatus && (resp.Header.Get(hy2UDPHeader) != "false" || resp.Header.Get(hy2RxHeader) != "auto") {
			t.Fatal("HY2 auth must disable UDP relay and advertise automatic congestion control")
		}
	}

	assertDenied := func(target string) {
		t.Helper()
		if err := readHY2Response(open(target)); err == nil || !strings.Contains(err.Error(), "status 1") {
			t.Fatalf("expected an HY2 rejection for %q, got %v", target, err)
		}
	}
	assertDenied("127.0.0.1:80")
	if err := readHY2Response(open(peerCarrierService)); err != nil {
		t.Fatalf("valid HY2 peer stream: %v", err)
	}
	assertDenied(peerCarrierService)
}

func TestHY2FastOpenPipeliningAndCancellation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cert, err := GenerateEphemeralTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	tr := &quic.Transport{Conn: socket}
	defer tr.Close()
	listener, err := tr.Listen(http3.ConfigureTLSConfig(cert), hy2QUICConfig(true))
	if err != nil {
		t.Fatal(err)
	}

	gotPipelined := make(chan string, 1)
	releaseResp := make(chan struct{})
	go func() {
		conn, err := listener.Accept(ctx)
		if err != nil {
			return
		}
		defer closeHY2Session(conn)
		h3 := http3.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(hy2AuthStatus)
			}),
			StreamDispatcher: func(frame http3.FrameType, stream *quic.Stream, err error) (bool, error) {
				if err != nil || frame != hy2TCPRequest {
					return false, nil
				}
				if _, err := readHY2Request(stream); err != nil {
					return true, err
				}
				// Client should be able to pipeline payload BEFORE server sends TCPResponse.
				buf := make([]byte, 5)
				if _, err := io.ReadFull(stream, buf); err != nil {
					return true, err
				}
				gotPipelined <- string(buf)
				<-releaseResp
				if err := writeHY2Response(stream, 0, ""); err != nil {
					return true, err
				}
				_, _ = stream.Write([]byte("world"))
				return true, nil
			},
		}
		_ = h3.ServeQUICConn(conn)
	}()

	conn, err := dialHY2(ctx, streamDialer(nil), socket.LocalAddr().String())
	if err != nil {
		t.Fatalf("FastOpen dialHY2 failed: %v", err)
	}
	defer conn.Close()

	// Write pipelines "hello" immediately behind TCPRequest (saving 1 RTT),
	// then waits for the server's TCPResponse before reporting success.
	writeErr := make(chan error, 1)
	go func() {
		_, err := conn.Write([]byte("hello"))
		writeErr <- err
	}()
	select {
	case got := <-gotPipelined:
		if got != "hello" {
			t.Fatalf("server got %q, want %q", got, "hello")
		}
	case err := <-writeErr:
		t.Fatalf("Write returned before server received pipelined payload: %v", err)
	case <-ctx.Done():
		t.Fatal("server did not receive FastOpen pipelined payload")
	}

	// Write must not report success until the server confirms the stream.
	select {
	case err := <-writeErr:
		t.Fatalf("Write returned before TCPResponse was sent: %v", err)
	case <-time.After(30 * time.Millisecond):
	}

	close(releaseResp)
	select {
	case err := <-writeErr:
		if err != nil {
			t.Fatalf("pipelined Write failed after accept: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("Write did not finish after TCPResponse was sent")
	}

	reply := make([]byte, 5)
	if _, err := io.ReadFull(conn, reply); err != nil || string(reply) != "world" {
		t.Fatalf("ReadFull after FastOpen = %q, err = %v", reply, err)
	}
}

func TestHY2SendBatchFailsOnPeerRejectionAndTimeout(t *testing.T) {
	t.Run("rejected stream", func(t *testing.T) {
		for iter := range 5 {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			cert, err := GenerateEphemeralTLSConfig()
			if err != nil {
				cancel()
				t.Fatal(err)
			}
			socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				cancel()
				t.Fatal(err)
			}
			tr := &quic.Transport{Conn: socket}
			listener, err := tr.Listen(http3.ConfigureTLSConfig(cert), hy2QUICConfig(true))
			if err != nil {
				tr.Close()
				socket.Close()
				cancel()
				t.Fatal(err)
			}
			go func() {
				conn, err := listener.Accept(ctx)
				if err != nil {
					return
				}
				defer closeHY2Session(conn)
				h3 := http3.Server{
					Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
						w.Header().Set(hy2UDPHeader, "false")
						w.Header().Set(hy2RxHeader, "auto")
						w.WriteHeader(hy2AuthStatus)
					}),
					StreamDispatcher: func(frame http3.FrameType, stream *quic.Stream, err error) (bool, error) {
						if err != nil || frame != hy2TCPRequest {
							return false, nil
						}
						if _, err := readHY2Request(stream); err != nil {
							return true, err
						}
						_ = writeHY2Response(stream, 1, "rejected peer stream")
						stream.CancelRead(0)
						_ = stream.Close()
						return true, nil
					},
				}
				_ = h3.ServeQUICConn(conn)
			}()

			driver, err := NewHY2Driver(nil, nil, nil)
			if err != nil {
				listener.Close()
				tr.Close()
				socket.Close()
				cancel()
				t.Fatal(err)
			}
			n, sendErr := driver.SendBatch(ctx, socket.LocalAddr().String(), [][]byte{[]byte("first-frame")})
			_ = driver.Close()
			_ = listener.Close()
			_ = tr.Close()
			_ = socket.Close()
			cancel()
			if n != 0 || sendErr == nil {
				t.Fatalf("iter %d: SendBatch = (%d, %v), want (0, non-nil error)", iter, n, sendErr)
			}
		}
	})

	t.Run("stalled response honors caller deadline", func(t *testing.T) {
		serverCtx, serverCancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer serverCancel()
		cert, err := GenerateEphemeralTLSConfig()
		if err != nil {
			t.Fatal(err)
		}
		socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close()
		tr := &quic.Transport{Conn: socket}
		defer tr.Close()
		listener, err := tr.Listen(http3.ConfigureTLSConfig(cert), hy2QUICConfig(true))
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		go func() {
			conn, err := listener.Accept(serverCtx)
			if err != nil {
				return
			}
			defer closeHY2Session(conn)
			h3 := http3.Server{
				Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set(hy2UDPHeader, "false")
					w.Header().Set(hy2RxHeader, "auto")
					w.WriteHeader(hy2AuthStatus)
				}),
				StreamDispatcher: func(frame http3.FrameType, stream *quic.Stream, err error) (bool, error) {
					if err != nil || frame != hy2TCPRequest {
						return false, nil
					}
					if _, err := readHY2Request(stream); err != nil {
						return true, err
					}
					return true, nil // Intentionally stall without sending TCPResponse.
				},
			}
			_ = h3.ServeQUICConn(conn)
		}()

		driver, err := NewHY2Driver(nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer driver.Close()

		callCtx, callCancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer callCancel()
		start := time.Now()
		n, sendErr := driver.SendBatch(callCtx, socket.LocalAddr().String(), [][]byte{[]byte("first-frame")})
		elapsed := time.Since(start)
		if n != 0 || sendErr == nil {
			t.Fatalf("SendBatch = (%d, %v), want (0, timeout error)", n, sendErr)
		}
		if elapsed > time.Second {
			t.Fatalf("SendBatch took %v, exceeded caller deadline", elapsed)
		}
	})

	t.Run("server pool full", func(t *testing.T) {
		socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close()
		server, err := NewHY2Driver(socket, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()

		// Fill the server's peer connection pool to capacity.
		server.TCPDriver.mu.Lock()
		for i := range maxTCPPeerConns {
			server.TCPDriver.conns["198.51.100.1:"+strconv.Itoa(10000+i)] = &tcpPeerConn{}
		}
		server.TCPDriver.mu.Unlock()
		defer func() {
			server.TCPDriver.mu.Lock()
			clear(server.TCPDriver.conns)
			server.TCPDriver.mu.Unlock()
		}()

		for iter := range 3 {
			client, err := NewHY2Driver(nil, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			n, sendErr := client.SendBatch(ctx, server.LocalAddr(), [][]byte{[]byte("first-frame")})
			cancel()
			_ = client.Close()
			if n != 0 || sendErr == nil {
				t.Fatalf("iter %d: SendBatch against full pool = (%d, %v), want (0, non-nil error)", iter, n, sendErr)
			}
		}
	})

	t.Run("stalled response honors active cancel without deadline", func(t *testing.T) {
		for iter := range 3 {
			serverCtx, serverCancel := context.WithTimeout(t.Context(), 5*time.Second)
			cert, err := GenerateEphemeralTLSConfig()
			if err != nil {
				serverCancel()
				t.Fatal(err)
			}
			socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				serverCancel()
				t.Fatal(err)
			}
			tr := &quic.Transport{Conn: socket}
			listener, err := tr.Listen(http3.ConfigureTLSConfig(cert), hy2QUICConfig(true))
			if err != nil {
				tr.Close()
				socket.Close()
				serverCancel()
				t.Fatal(err)
			}
			gotFirstFrame := make(chan struct{})
			go func() {
				conn, err := listener.Accept(serverCtx)
				if err != nil {
					return
				}
				defer closeHY2Session(conn)
				h3 := http3.Server{
					Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
						w.Header().Set(hy2UDPHeader, "false")
						w.Header().Set(hy2RxHeader, "auto")
						w.WriteHeader(hy2AuthStatus)
					}),
					StreamDispatcher: func(frame http3.FrameType, stream *quic.Stream, err error) (bool, error) {
						if err != nil || frame != hy2TCPRequest {
							return false, nil
						}
						if _, err := readHY2Request(stream); err != nil {
							return true, err
						}
						// Read the pipelined length-prefixed first frame, then stall without replying.
						buf := make([]byte, 2+len("first-frame"))
						if _, err := io.ReadFull(stream, buf); err != nil {
							return true, err
						}
						close(gotFirstFrame)
						return true, nil
					},
				}
				_ = h3.ServeQUICConn(conn)
			}()

			driver, err := NewHY2Driver(nil, nil, nil)
			if err != nil {
				listener.Close()
				tr.Close()
				socket.Close()
				serverCancel()
				t.Fatal(err)
			}
			// No deadline on callCtx — only active cancellation.
			callCtx, callCancel := context.WithCancel(t.Context())
			type sendRes struct {
				n   int
				err error
			}
			done := make(chan sendRes, 1)
			go func() {
				n, err := driver.SendBatch(callCtx, socket.LocalAddr().String(), [][]byte{[]byte("first-frame")})
				done <- sendRes{n: n, err: err}
			}()

			select {
			case <-gotFirstFrame:
			case res := <-done:
				callCancel()
				_ = driver.Close()
				_ = listener.Close()
				_ = tr.Close()
				_ = socket.Close()
				serverCancel()
				t.Fatalf("iter %d: SendBatch returned early before first frame arrived: (%d, %v)", iter, res.n, res.err)
			case <-serverCtx.Done():
				callCancel()
				_ = driver.Close()
				_ = listener.Close()
				_ = tr.Close()
				_ = socket.Close()
				serverCancel()
				t.Fatalf("iter %d: server did not receive pipelined first frame", iter)
			}

			cancelAt := time.Now()
			callCancel()
			select {
			case res := <-done:
				elapsed := time.Since(cancelAt)
				_ = driver.Close()
				_ = listener.Close()
				_ = tr.Close()
				_ = socket.Close()
				serverCancel()
				if res.n != 0 || !errors.Is(res.err, context.Canceled) {
					t.Fatalf("iter %d: SendBatch = (%d, %v), want (0, context.Canceled)", iter, res.n, res.err)
				}
				if elapsed > 250*time.Millisecond {
					t.Fatalf("iter %d: SendBatch took %v after cancel(), want < 250ms", iter, elapsed)
				}
			case <-time.After(250 * time.Millisecond):
				_ = driver.Close()
				_ = listener.Close()
				_ = tr.Close()
				_ = socket.Close()
				serverCancel()
				t.Fatalf("iter %d: SendBatch did not return within 250ms of cancel()", iter)
			}
		}
	})
}

func TestHY2InboundReservationInvalidatedByReset(t *testing.T) {
	driver, err := NewHY2Driver(nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer driver.Close()

	const peerAddr = "198.51.100.42:54321"
	for iter := range 3 {
		oldToken, ok := driver.TCPDriver.reserveInbound(peerAddr)
		if !ok || oldToken == 0 {
			t.Fatalf("iter %d: reserveInbound failed", iter)
		}
		driver.TCPDriver.ResetConnections()

		// Stale commit after ResetConnections must be rejected.
		a, b := net.Pipe()
		if driver.TCPDriver.commitInbound(peerAddr, oldToken, a) {
			_ = a.Close()
			_ = b.Close()
			t.Fatalf("iter %d: stale pre-reset reservation committed after ResetConnections", iter)
		}
		_ = a.Close()
		_ = b.Close()

		// A fresh post-reset reservation must not be clobbered by releasing or
		// committing the stale pre-reset token.
		newToken, ok := driver.TCPDriver.reserveInbound(peerAddr)
		if !ok || newToken == 0 || newToken == oldToken {
			t.Fatalf("iter %d: post-reset reserveInbound = (%d, %t), old=%d", iter, newToken, ok, oldToken)
		}
		driver.TCPDriver.releaseInbound(peerAddr, oldToken)
		c, d := net.Pipe()
		if driver.TCPDriver.commitInbound(peerAddr, oldToken, c) {
			_ = c.Close()
			_ = d.Close()
			t.Fatalf("iter %d: stale token stole post-reset reservation", iter)
		}
		if !driver.TCPDriver.commitInbound(peerAddr, newToken, c) {
			_ = c.Close()
			_ = d.Close()
			t.Fatalf("iter %d: valid post-reset reservation failed to commit", iter)
		}
		driver.TCPDriver.ResetConnections()
		_ = d.Close()
	}
}

func TestTCPDriverInboundReservationAndOutboundDialOccupancy(t *testing.T) {
	const peerAddr = "198.51.100.77:54321"

	t.Run("reserve before dial waits and reuses committed inbound conn", func(t *testing.T) {
		for iter := range 3 {
			dialCalls := 0
			td := newStreamDriver("hy2", nil, func(context.Context, string, string) (net.Conn, error) {
				dialCalls++
				a, _ := net.Pipe()
				return a, nil
			}, nil)

			token, ok := td.reserveInbound(peerAddr)
			if !ok {
				td.Close()
				t.Fatalf("iter %d: reserveInbound failed", iter)
			}

			type dialRes struct {
				tc  *tcpPeerConn
				err error
			}
			dialDone := make(chan dialRes, 1)
			go func() {
				tc, err := td.dialPeer(t.Context(), peerAddr)
				dialDone <- dialRes{tc: tc, err: err}
			}()

			// Outbound dial must wait while the inbound reservation is pending.
			select {
			case res := <-dialDone:
				td.Close()
				t.Fatalf("iter %d: dialPeer preempted inbound reservation: (%v, %v)", iter, res.tc, res.err)
			case <-time.After(25 * time.Millisecond):
			}

			inA, inB := net.Pipe()
			if !td.commitInbound(peerAddr, token, inA) {
				_ = inA.Close()
				_ = inB.Close()
				td.Close()
				t.Fatalf("iter %d: commitInbound failed", iter)
			}
			res := <-dialDone
			if res.err != nil || res.tc == nil || res.tc.conn != inA || dialCalls != 0 {
				_ = inB.Close()
				td.Close()
				t.Fatalf("iter %d: dialPeer = (%v, %v), dialCalls=%d; want reused inbound conn", iter, res.tc, res.err, dialCalls)
			}
			_ = inB.Close()
			_ = td.Close()
		}
	})

	t.Run("dial in flight blocks reserveInbound on same address", func(t *testing.T) {
		for iter := range 3 {
			dialStarted := make(chan struct{})
			releaseDial := make(chan struct{})
			td := newStreamDriver("hy2", nil, func(context.Context, string, string) (net.Conn, error) {
				close(dialStarted)
				<-releaseDial
				a, _ := net.Pipe()
				return a, nil
			}, nil)

			dialDone := make(chan error, 1)
			go func() {
				_, err := td.dialPeer(t.Context(), peerAddr)
				dialDone <- err
			}()
			<-dialStarted

			if token, ok := td.reserveInbound(peerAddr); ok || token != 0 {
				close(releaseDial)
				<-dialDone
				td.Close()
				t.Fatalf("iter %d: reserveInbound succeeded while outbound dial was in flight", iter)
			}
			close(releaseDial)
			if err := <-dialDone; err != nil {
				td.Close()
				t.Fatalf("iter %d: dialPeer failed: %v", iter, err)
			}
			_ = td.Close()
		}
	})

	t.Run("reset while waiting on inbound reservation returns net.ErrClosed without dialing", func(t *testing.T) {
		for iter := range 10 {
			var dialCalls atomic.Int32
			td := newStreamDriver("hy2", nil, func(context.Context, string, string) (net.Conn, error) {
				dialCalls.Add(1)
				a, b := net.Pipe()
				_ = b.Close()
				return a, nil
			}, nil)

			if _, ok := td.reserveInbound(peerAddr); !ok {
				td.Close()
				t.Fatalf("iter %d: reserveInbound failed", iter)
			}

			type sendRes struct {
				n   int
				err error
			}
			sendDone := make(chan sendRes, 1)
			go func() {
				n, err := td.SendBatch(t.Context(), peerAddr, [][]byte{[]byte("frame")})
				sendDone <- sendRes{n: n, err: err}
			}()

			select {
			case res := <-sendDone:
				td.Close()
				t.Fatalf("iter %d: SendBatch returned before ResetConnections: (%d, %v)", iter, res.n, res.err)
			case <-time.After(25 * time.Millisecond):
			}

			td.ResetConnections()

			select {
			case res := <-sendDone:
				_ = td.Close()
				if res.n != 0 || !errors.Is(res.err, net.ErrClosed) {
					t.Fatalf("iter %d: SendBatch = (%d, %v), want (0, net.ErrClosed)", iter, res.n, res.err)
				}
				if got := dialCalls.Load(); got != 0 {
					t.Fatalf("iter %d: dialCalls = %d after ResetConnections, want 0", iter, got)
				}
			case <-time.After(time.Second):
				_ = td.Close()
				t.Fatalf("iter %d: SendBatch did not wake up after ResetConnections", iter)
			}
		}
	})

	t.Run("normal releaseInbound wakes waiter to retry and dial", func(t *testing.T) {
		for iter := range 3 {
			var dialCalls atomic.Int32
			peerConns := make(chan net.Conn, 1)
			td := newStreamDriver("hy2", nil, func(context.Context, string, string) (net.Conn, error) {
				dialCalls.Add(1)
				a, b := net.Pipe()
				peerConns <- b
				return a, nil
			}, nil)

			token, ok := td.reserveInbound(peerAddr)
			if !ok {
				td.Close()
				t.Fatalf("iter %d: reserveInbound failed", iter)
			}

			dialDone := make(chan error, 1)
			go func() {
				_, err := td.dialPeer(t.Context(), peerAddr)
				dialDone <- err
			}()

			select {
			case err := <-dialDone:
				td.Close()
				t.Fatalf("iter %d: dialPeer returned before releaseInbound: %v", iter, err)
			case <-time.After(25 * time.Millisecond):
			}

			td.releaseInbound(peerAddr, token)

			select {
			case err := <-dialDone:
				select {
				case b := <-peerConns:
					_ = b.Close()
				default:
				}
				_ = td.Close()
				if err != nil {
					t.Fatalf("iter %d: dialPeer after releaseInbound failed: %v", iter, err)
				}
				if got := dialCalls.Load(); got != 1 {
					t.Fatalf("iter %d: dialCalls = %d after releaseInbound, want 1", iter, got)
				}
			case <-time.After(time.Second):
				_ = td.Close()
				t.Fatalf("iter %d: dialPeer did not retry after releaseInbound", iter)
			}
		}
	})
}

func TestHY2DialCancellationDuringAuth(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cert, err := GenerateEphemeralTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	tr := &quic.Transport{Conn: socket}
	defer tr.Close()
	listener, err := tr.Listen(http3.ConfigureTLSConfig(cert), hy2QUICConfig(true))
	if err != nil {
		t.Fatal(err)
	}

	authReceived := make(chan struct{})
	go func() {
		conn, err := listener.Accept(ctx)
		if err != nil {
			return
		}
		defer closeHY2Session(conn)
		h3 := http3.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				close(authReceived)
				<-r.Context().Done()
			}),
		}
		_ = h3.ServeQUICConn(conn)
	}()
	result := make(chan error, 1)
	go func() {
		conn, err := dialHY2(ctx, streamDialer(nil), socket.LocalAddr().String())
		if conn != nil {
			_ = conn.Close()
		}
		result <- err
	}()
	select {
	case <-authReceived:
	case err := <-result:
		t.Fatalf("dial ended before sending auth request: %v", err)
	case <-ctx.Done():
		t.Fatal("client did not send auth request")
	}

	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("dial returned %v, want context cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("dial did not stop after cancellation")
	}
}
