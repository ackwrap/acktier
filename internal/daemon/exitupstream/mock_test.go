package exitupstream

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// mockSOCKS5Server is a lightweight in-process RFC 1928 + RFC 1929 SOCKS5 server
// supporting TCP CONNECT and UDP ASSOCIATE for unit testing.
type mockSOCKS5Server struct {
	t                  *testing.T
	ln                 net.Listener
	username           string
	password           string
	disableUDP         bool
	udpBindUnspecified bool
	injectBadUDPPkt    atomic.Bool

	tcpHits atomic.Int64
	udpHits atomic.Int64

	mu        sync.Mutex
	ctrlConns map[net.Conn]struct{}
	closed    bool
	wg        sync.WaitGroup
}

type mockSOCKS5Options struct {
	username           string
	password           string
	disableUDP         bool
	udpBindUnspecified bool
}

func startMockSOCKS5(t *testing.T, opts mockSOCKS5Options) *mockSOCKS5Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5: %v", err)
	}
	s := &mockSOCKS5Server{
		t:                  t,
		ln:                 ln,
		username:           opts.username,
		password:           opts.password,
		disableUDP:         opts.disableUDP,
		udpBindUnspecified: opts.udpBindUnspecified,
		ctrlConns:          make(map[net.Conn]struct{}),
	}
	s.wg.Add(1)
	go s.acceptLoop()
	t.Cleanup(s.Close)
	return s
}

func (s *mockSOCKS5Server) Addr() string {
	return s.ln.Addr().String()
}

func (s *mockSOCKS5Server) URL() string {
	if s.username != "" || s.password != "" {
		return fmt.Sprintf("socks5://%s:%s@%s", s.username, s.password, s.Addr())
	}
	return "socks5://" + s.Addr()
}

func (s *mockSOCKS5Server) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	for c := range s.ctrlConns {
		_ = c.Close()
	}
	s.mu.Unlock()
	_ = s.ln.Close()
	s.wg.Wait()
}

func (s *mockSOCKS5Server) CloseAllControlConns() {
	s.mu.Lock()
	for c := range s.ctrlConns {
		_ = c.Close()
	}
	s.mu.Unlock()
}

func (s *mockSOCKS5Server) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handleConn(conn)
		}()
	}
}

func (s *mockSOCKS5Server) handleConn(conn net.Conn) {
	defer conn.Close()

	// 1. Greeting.
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != socks5Version {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}

	requireAuth := s.username != "" || s.password != ""
	if requireAuth {
		if !bytes.Contains(methods, []byte{authUserPass}) {
			_, _ = conn.Write([]byte{socks5Version, authNoAcceptable})
			return
		}
		if _, err := conn.Write([]byte{socks5Version, authUserPass}); err != nil {
			return
		}
		var ah [2]byte
		if _, err := io.ReadFull(conn, ah[:]); err != nil || ah[0] != userPassVersion {
			return
		}
		uBuf := make([]byte, int(ah[1]))
		if _, err := io.ReadFull(conn, uBuf); err != nil {
			return
		}
		var pl [1]byte
		if _, err := io.ReadFull(conn, pl[:]); err != nil {
			return
		}
		pBuf := make([]byte, int(pl[0]))
		if _, err := io.ReadFull(conn, pBuf); err != nil {
			return
		}
		if string(uBuf) != s.username || string(pBuf) != s.password {
			_, _ = conn.Write([]byte{userPassVersion, 0x01})
			return
		}
		if _, err := conn.Write([]byte{userPassVersion, userPassOK}); err != nil {
			return
		}
	} else {
		if !bytes.Contains(methods, []byte{authNone}) {
			_, _ = conn.Write([]byte{socks5Version, authNoAcceptable})
			return
		}
		if _, err := conn.Write([]byte{socks5Version, authNone}); err != nil {
			return
		}
	}

	// 2. Request.
	var req [3]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil || req[0] != socks5Version {
		return
	}
	host, port, err := readSOCKS5Addr(conn)
	if err != nil {
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))

	switch req[1] {
	case cmdConnect:
		s.tcpHits.Add(1)
		up, err := net.DialTimeout("tcp", target, 2*time.Second)
		if err != nil {
			_, _ = conn.Write([]byte{socks5Version, 0x05, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
			return
		}
		defer up.Close()
		reply := []byte{socks5Version, 0x00, 0x00}
		reply, _ = encodeSOCKS5Addr(reply, up.LocalAddr().String(), true)
		if _, err := conn.Write(reply); err != nil {
			return
		}
		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(up, conn); done <- struct{}{} }()
		go func() { _, _ = io.Copy(conn, up); done <- struct{}{} }()
		<-done
	case cmdUDPAssociate:
		if s.disableUDP {
			_, _ = conn.Write([]byte{socks5Version, 0x07, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
			return
		}
		s.udpHits.Add(1)
		s.handleUDPAssociate(conn)
	default:
		_, _ = conn.Write([]byte{socks5Version, 0x07, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	}
}

func (s *mockSOCKS5Server) handleUDPAssociate(ctrlConn net.Conn) {
	relayConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		_, _ = ctrlConn.Write([]byte{socks5Version, 0x01, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
		return
	}
	defer relayConn.Close()

	relayAddr := relayConn.LocalAddr().(*net.UDPAddr)
	bndAddr := relayAddr.String()
	if s.udpBindUnspecified {
		bndAddr = fmt.Sprintf("0.0.0.0:%d", relayAddr.Port)
	}
	reply := []byte{socks5Version, 0x00, 0x00}
	reply, _ = encodeSOCKS5Addr(reply, bndAddr, false)
	if _, err := ctrlConn.Write(reply); err != nil {
		return
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.ctrlConns[ctrlConn] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.ctrlConns, ctrlConn)
		s.mu.Unlock()
	}()

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		for {
			n, clientAddr, err := relayConn.ReadFrom(buf)
			if err != nil {
				return
			}
			raw := buf[:n]
			if len(raw) < 4 || raw[2] != 0 {
				continue
			}
			r := bytes.NewReader(raw[3:])
			dstHost, dstPort, err := readSOCKS5Addr(r)
			if err != nil {
				continue
			}
			payload := raw[len(raw)-r.Len():]
			target := net.JoinHostPort(dstHost, strconv.Itoa(int(dstPort)))
			outConn, err := net.DialTimeout("udp", target, 2*time.Second)
			if err != nil {
				continue
			}
			_ = outConn.SetDeadline(time.Now().Add(2 * time.Second))
			_, wErr := outConn.Write(payload)
			respBuf := make([]byte, 65535)
			var rn int
			if wErr == nil {
				rn, wErr = outConn.Read(respBuf)
			}
			_ = outConn.Close()
			if wErr != nil {
				continue
			}

			if s.injectBadUDPPkt.Load() {
				// Send a fragmented (FRAG=1) packet and a truncated packet that the client must drop.
				_, _ = relayConn.WriteTo([]byte{0x00, 0x00, 0x01, atypIPv4, 127, 0, 0, 1, 0, 53, 'b', 'a', 'd'}, clientAddr)
				_, _ = relayConn.WriteTo([]byte{0x00, 0x00}, clientAddr)
			}

			hdr, _ := buildSOCKS5UDPHeader(target)
			pkt := append(hdr, respBuf[:rn]...)
			_, _ = relayConn.WriteTo(pkt, clientAddr)
		}
	}()

	// Hold association alive until TCP control connection closes.
	var one [1]byte
	for {
		if _, err := ctrlConn.Read(one[:]); err != nil {
			_ = relayConn.Close()
			<-done
			return
		}
	}
}

func startTCPEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp echo: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func startUDPEchoServer(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().String()
}

// startMockDNSServer listens on both UDP and TCP on the same loopback port.
func startMockDNSServer(t *testing.T, truncateUDP bool) (addr string, udpCount, tcpCount *atomic.Int64) {
	t.Helper()
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock dns tcp: %v", err)
	}
	port := tcpLn.Addr().(*net.TCPAddr).Port
	udpPC, err := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		_ = tcpLn.Close()
		t.Fatalf("listen mock dns udp: %v", err)
	}
	t.Cleanup(func() {
		_ = tcpLn.Close()
		_ = udpPC.Close()
	})

	udpCount = &atomic.Int64{}
	tcpCount = &atomic.Int64{}

	buildReply := func(query []byte, tc bool, tag byte) []byte {
		resp := make([]byte, len(query)+4)
		copy(resp, query)
		resp[2] = 0x81 // QR=1, RD=1
		if tc {
			resp[2] |= 0x02 // TC=1
		}
		resp[3] = 0x80 // RA=1
		resp[len(query)] = 0xde
		resp[len(query)+1] = 0xad
		resp[len(query)+2] = 0xbe
		resp[len(query)+3] = tag
		return resp
	}

	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := udpPC.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			udpCount.Add(1)
			reply := buildReply(buf[:n], truncateUDP, 'U')
			_, _ = udpPC.WriteTo(reply, from)
		}
	}()

	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lb [2]byte
				if _, err := io.ReadFull(conn, lb[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(lb[:]))
				if _, err := io.ReadFull(conn, q); err != nil {
					return
				}
				tcpCount.Add(1)
				reply := buildReply(q, false, 'T')
				frame := make([]byte, 2+len(reply))
				binary.BigEndian.PutUint16(frame[:2], uint16(len(reply)))
				copy(frame[2:], reply)
				_, _ = conn.Write(frame)
			}(c)
		}
	}()

	return tcpLn.Addr().String(), udpCount, tcpCount
}

func sampleDNSQuery(id uint16) []byte {
	q := make([]byte, 29)
	binary.BigEndian.PutUint16(q[0:2], id)
	q[2] = 0x01 // RD=1
	q[5] = 0x01 // QDCOUNT=1
	copy(q[12:], []byte{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1})
	return q
}

func deadLocalAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve dead port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}
