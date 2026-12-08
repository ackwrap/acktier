package engine_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/ackwrap/acktier/internal/daemon/dns"
	"github.com/ackwrap/acktier/internal/daemon/engine"
	"github.com/ackwrap/acktier/internal/daemon/kernelforward"
	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/server/control"
	"github.com/ackwrap/acktier/internal/server/store"
)

func approveNodeRoutes(t *testing.T, httpCli *http.Client, nodeID any, routes []netip.Prefix) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"routes": routes})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:8080/api/v1/admin/nodes/%v/routes/approve", nodeID), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer adm_test")
	resp, err := httpCli.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("approve routes for node %v failed: err=%v resp=%v", nodeID, err, resp)
	}
	_ = resp.Body.Close()
}

func buildDNSQueryForHost(t *testing.T, id uint16, host string, qtype dnsmessage.Type) []byte {
	t.Helper()
	fqdn := strings.TrimSuffix(host, ".") + "."
	name, err := dnsmessage.NewName(fqdn)
	if err != nil {
		t.Fatalf("NewName(%q): %v", fqdn, err)
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{Name: name, Type: qtype, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	wire, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func buildDNSReplyA(query []byte, ip netip.Addr, ttl uint32) ([]byte, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(query)
	if err != nil {
		return nil, err
	}
	q, err := p.Question()
	if err != nil {
		return nil, err
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 hdr.ID,
		Response:           true,
		Authoritative:      true,
		RecursionAvailable: true,
		RCode:              dnsmessage.RCodeSuccess,
	})
	_ = b.StartQuestions()
	_ = b.Question(q)
	_ = b.StartAnswers()
	if ip.Is4() {
		_ = b.AResource(dnsmessage.ResourceHeader{
			Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: ttl,
		}, dnsmessage.AResource{A: ip.As4()})
	} else {
		_ = b.AAAAResource(dnsmessage.ResourceHeader{
			Name: q.Name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: ttl,
		}, dnsmessage.AAAAResource{AAAA: ip.As16()})
	}
	return b.Finish()
}

func parseFirstAnswerIP(t *testing.T, reply []byte) netip.Addr {
	t.Helper()
	var p dnsmessage.Parser
	hdr, err := p.Start(reply)
	if err != nil {
		t.Fatalf("parse DNS reply header: %v", err)
	}
	if hdr.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("unexpected DNS RCode: %v", hdr.RCode)
	}
	if err := p.SkipAllQuestions(); err != nil {
		t.Fatalf("skip questions: %v", err)
	}
	for {
		rh, err := p.AnswerHeader()
		if err != nil {
			t.Fatalf("read answer header: %v", err)
		}
		switch rh.Type {
		case dnsmessage.TypeA:
			a, err := p.AResource()
			if err != nil {
				t.Fatal(err)
			}
			return netip.AddrFrom4(a.A)
		case dnsmessage.TypeAAAA:
			aaaa, err := p.AAAAResource()
			if err != nil {
				t.Fatal(err)
			}
			return netip.AddrFrom16(aaaa.AAAA)
		default:
			if err := p.SkipAnswer(); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func startSelectiveMockUDPDNS(t *testing.T, records map[string]netip.Addr) (string, *atomic.Int64) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen selective mock dns: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	var hits atomic.Int64
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			query := append([]byte(nil), buf[:n]...)
			var p dnsmessage.Parser
			if _, err := p.Start(query); err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			hits.Add(1)
			qName := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
			ip, ok := records[qName]
			if !ok {
				ip = netip.MustParseAddr("203.0.113.250")
			}
			reply, err := buildDNSReplyA(query, ip, 120)
			if err == nil {
				_, _ = pc.WriteTo(reply, addr)
			}
		}
	}()
	return pc.LocalAddr().String(), &hits
}

func startTaggedUDPEcho(t *testing.T, prefix string) (string, *atomic.Int64) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tagged udp echo: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	var hits atomic.Int64
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			hits.Add(1)
			out := append([]byte(prefix), buf[:n]...)
			_, _ = pc.WriteTo(out, addr)
		}
	}()
	return pc.LocalAddr().String(), &hits
}

func startTaggedTCPEcho(t *testing.T, prefix string) (string, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tagged tcp echo: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var hits atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				buf := make([]byte, 1024)
				n, err := conn.Read(buf)
				if err != nil {
					return
				}
				_, _ = conn.Write(append([]byte(prefix), buf[:n]...))
			}(c)
		}
	}()
	return ln.Addr().String(), &hits
}

func queryTUNUDP(t *testing.T, dev *tun.MemoryDevice, srcIP, dstIP netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	t.Helper()
	pkt := pktutil.BuildUDPPacket(srcIP, dstIP, srcPort, dstPort, payload)
	if err := dev.InjectOutbound(pkt); err != nil {
		t.Fatalf("InjectOutbound: %v", err)
	}
	deadline := time.After(3 * time.Second)
	for {
		select {
		case raw := <-dev.ReceiveInbound():
			parsed, err := pktutil.Parse(raw)
			if err != nil {
				continue
			}
			if parsed.Proto == pktutil.ProtoUDP && parsed.SrcIP == dstIP && parsed.DstIP == srcIP &&
				parsed.SrcPort == dstPort && parsed.DstPort == srcPort {
				return append([]byte(nil), parsed.Payload...)
			}
		case <-deadline:
			t.Fatalf("timed out waiting for UDP reply from %s:%d to %s:%d", dstIP, dstPort, srcIP, srcPort)
		}
	}
}

func buildMinimalIPv4TCPPacket(srcIP, dstIP netip.Addr, srcPort, dstPort uint16, seq, ack uint32, flags uint8, payload []byte) []byte {
	tcpLen := 20 + len(payload)
	totalLen := 20 + tcpLen
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	pkt[2] = byte(totalLen >> 8)
	pkt[3] = byte(totalLen)
	pkt[8] = 64
	pkt[9] = pktutil.ProtoTCP
	s4, d4 := srcIP.As4(), dstIP.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])

	// IPv4 header checksum
	var ipSum uint32
	for i := 0; i < 20; i += 2 {
		ipSum += uint32(pkt[i])<<8 | uint32(pkt[i+1])
	}
	for ipSum > 0xffff {
		ipSum = (ipSum >> 16) + (ipSum & 0xffff)
	}
	ipCsum := ^uint16(ipSum)
	pkt[10], pkt[11] = byte(ipCsum>>8), byte(ipCsum)

	tcp := pkt[20:]
	tcp[0], tcp[1] = byte(srcPort>>8), byte(srcPort)
	tcp[2], tcp[3] = byte(dstPort>>8), byte(dstPort)
	tcp[4], tcp[5], tcp[6], tcp[7] = byte(seq>>24), byte(seq>>16), byte(seq>>8), byte(seq)
	tcp[8], tcp[9], tcp[10], tcp[11] = byte(ack>>24), byte(ack>>16), byte(ack>>8), byte(ack)
	tcp[12] = 5 << 4
	tcp[13] = flags
	tcp[14], tcp[15] = 0xff, 0xff // Window 65535
	copy(tcp[20:], payload)

	var sum uint32
	for i := 0; i < 4; i += 2 {
		sum += uint32(s4[i])<<8 | uint32(s4[i+1])
		sum += uint32(d4[i])<<8 | uint32(d4[i+1])
	}
	sum += uint32(pktutil.ProtoTCP) + uint32(tcpLen)
	for i := 0; i+1 < tcpLen; i += 2 {
		sum += uint32(tcp[i])<<8 | uint32(tcp[i+1])
	}
	if tcpLen%2 == 1 {
		sum += uint32(tcp[tcpLen-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	csum := ^uint16(sum)
	tcp[16], tcp[17] = byte(csum>>8), byte(csum)
	return pkt
}

func roundTripTUNTCP(t *testing.T, dev *tun.MemoryDevice, srcIP, dstIP netip.Addr, srcPort, dstPort uint16, msg []byte) []byte {
	t.Helper()
	var clientSeq uint32 = 1000
	syn := buildMinimalIPv4TCPPacket(srcIP, dstIP, srcPort, dstPort, clientSeq, 0, pktutil.TCPFlagSYN, nil)
	if err := dev.InjectOutbound(syn); err != nil {
		t.Fatalf("inject TCP SYN: %v", err)
	}

	var serverSeq uint32
	deadline := time.After(3 * time.Second)
	for {
		select {
		case raw := <-dev.ReceiveInbound():
			p, err := pktutil.Parse(raw)
			if err != nil || p.Proto != pktutil.ProtoTCP || p.SrcIP != dstIP || p.DstPort != srcPort {
				continue
			}
			if p.TCPFlags&(pktutil.TCPFlagSYN|pktutil.TCPFlagACK) == (pktutil.TCPFlagSYN | pktutil.TCPFlagACK) {
				ihl := int(raw[0]&0x0f) * 4
				serverSeq = uint32(raw[ihl+4])<<24 | uint32(raw[ihl+5])<<16 | uint32(raw[ihl+6])<<8 | uint32(raw[ihl+7])
				goto connected
			}
		case <-deadline:
			t.Fatalf("timed out waiting for TCP SYN-ACK from %s:%d", dstIP, dstPort)
		}
	}

connected:
	clientSeq++
	serverNext := serverSeq + 1
	ack := buildMinimalIPv4TCPPacket(srcIP, dstIP, srcPort, dstPort, clientSeq, serverNext, pktutil.TCPFlagACK, nil)
	_ = dev.InjectOutbound(ack)

	psh := buildMinimalIPv4TCPPacket(srcIP, dstIP, srcPort, dstPort, clientSeq, serverNext, pktutil.TCPFlagPSH|pktutil.TCPFlagACK, msg)
	if err := dev.InjectOutbound(psh); err != nil {
		t.Fatalf("inject TCP PSH: %v", err)
	}
	clientSeq += uint32(len(msg))

	deadline = time.After(3 * time.Second)
	for {
		select {
		case raw := <-dev.ReceiveInbound():
			p, err := pktutil.Parse(raw)
			if err != nil || p.Proto != pktutil.ProtoTCP || p.SrcIP != dstIP || p.DstPort != srcPort {
				continue
			}
			if len(p.Payload) > 0 {
				fin := buildMinimalIPv4TCPPacket(srcIP, dstIP, srcPort, dstPort, clientSeq, serverNext+uint32(len(p.Payload)), pktutil.TCPFlagFIN|pktutil.TCPFlagACK, nil)
				_ = dev.InjectOutbound(fin)
				return append([]byte(nil), p.Payload...)
			}
		case <-deadline:
			t.Fatalf("timed out waiting for TCP data reply from %s:%d", dstIP, dstPort)
		}
	}
}

func TestExitDirectBypassDomainSplitDNSAndDataPlane(t *testing.T) {
	tmp := t.TempDir()
	st, err := store.NewFileStore(filepath.Join(tmp, "center", "state.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pak, err := st.CreatePreAuthKey("bypass-e2e", true, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	ctrlSrv := control.NewServer(control.Config{
		AdminToken: "adm_test",
		PublicHost: "10.0.0.100",
		RelayAddr:  "10.0.0.100:8080",
	}, st)
	httpCli := &http.Client{Transport: &memRoundTripper{handler: ctrlSrv.Handler()}}
	relayDial := makeRelayDialer(ctrlSrv.Relay())
	udpSw := newMemUDPSwitch()

	// Mock direct vs exit backends.
	// Use 203.0.113.x (RFC 5737 test range) so direct routing is proven to come
	// strictly from the learned direct-bypass DNS IP cache!
	directDNSAddr, directDNSHits := startSelectiveMockUDPDNS(t, map[string]netip.Addr{
		"www.bilibili.com":  netip.MustParseAddr("203.0.113.10"),
		"live.bilibili.com": netip.MustParseAddr("203.0.113.55"),
		"www.gov.cn":        netip.MustParseAddr("203.0.113.11"),
		"ip.sb":             netip.MustParseAddr("203.0.113.12"),
		"pan-baidu-cdn.net": netip.MustParseAddr("203.0.113.13"),
	})
	directUDPAddr, directUDPHits := startTaggedUDPEcho(t, "DIRECT-UDP:")
	directTCPAddr, directTCPHits := startTaggedTCPEcho(t, "DIRECT-TCP:")

	exitUDPAddr, exitUDPHits := startTaggedUDPEcho(t, "EXIT-UDP:")
	exitTCPAddr, exitTCPHits := startTaggedTCPEcho(t, "EXIT-TCP:")
	var exitDNSHits atomic.Int64
	exitRecords := map[string]netip.Addr{
		"www.google.com":   netip.MustParseAddr("198.51.100.88"),
		"sub.ip.sb":        netip.MustParseAddr("198.51.100.89"),
		"www.bilibili.com": netip.MustParseAddr("198.51.100.99"), // fallback after bypass is cleared
	}

	// 1. Start Exit Node.
	exitState, _ := state.LoadOrCreate(filepath.Join(tmp, "exit.json"))
	exitTUN := tun.NewMemoryDevice("ack-exit", tun.DefaultMTU)
	engExit, err := engine.New(engine.Options{
		State:          exitState,
		TUN:            exitTUN,
		UDPConn:        udpSw.Listen("198.51.100.10:51820"),
		HTTPClient:     httpCli,
		RelayDial:      relayDial,
		ExitForwarding: kernelforward.ModeUserspace,
		ExitDNSQuery: func(_ context.Context, query []byte) ([]byte, error) {
			exitDNSHits.Add(1)
			var p dnsmessage.Parser
			_, _ = p.Start(query)
			q, _ := p.Question()
			qName := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
			ip, ok := exitRecords[qName]
			if !ok {
				ip = netip.MustParseAddr("198.51.100.200")
			}
			return buildDNSReplyA(query, ip, 120)
		},
		GatewayUDPDial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, exitUDPAddr)
		},
		GatewayTCPDial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, exitTCPAddr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer engExit.Close()

	exitNM, err := engExit.Up(context.Background(), engine.UpRequest{
		ServerURL:        "http://127.0.0.1:8080",
		AuthKey:          pak.Key,
		Hostname:         "exit-gw",
		AdvertisedRoutes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
	})
	if err != nil {
		t.Fatal(err)
	}
	approveNodeRoutes(t, httpCli, exitNM.Self.ID, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")})

	// 2. Start Client Node with local direct-bypass dialers.
	cliState, _ := state.LoadOrCreate(filepath.Join(tmp, "client.json"))
	cliTUN := tun.NewMemoryDevice("ack-cli", tun.DefaultMTU)
	engCli, err := engine.New(engine.Options{
		State:          cliState,
		TUN:            cliTUN,
		UDPConn:        udpSw.Listen("198.51.100.20:51820"),
		HTTPClient:     httpCli,
		RelayDial:      relayDial,
		ExitForwarding: kernelforward.ModeUserspace,
		GatewayUDPDial: func(ctx context.Context, network, address string) (net.Conn, error) {
			// Let local direct DNS queries dial the real mock UDP DNS server on 127.0.0.1,
			// while redirecting data-plane UDP traffic to our tagged direct UDP echo server.
			if address == directDNSAddr {
				return (&net.Dialer{}).DialContext(ctx, network, address)
			}
			return (&net.Dialer{}).DialContext(ctx, network, directUDPAddr)
		},
		GatewayTCPDial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, directTCPAddr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer engCli.Close()

	cliNM, err := engCli.Up(context.Background(), engine.UpRequest{
		ServerURL: "http://127.0.0.1:8080",
		AuthKey:   pak.Key,
		Hostname:  "laptop",
	})
	if err != nil {
		t.Fatal(err)
	}
	cliIP := cliNM.Self.IPv4
	exitOverlayIP := exitNM.Self.IPv4

	pingCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := engCli.PingPeer(pingCtx, "exit-gw"); err != nil {
		t.Fatalf("PingPeer(exit-gw): %v", err)
	}

	// Configure exit-gw + custom domain bypass rules + custom direct DNS.
	if err := engCli.ApplyExitNodeOptions(engine.ExitNodeOptions{
		Target:        "exit-gw",
		BypassDomains: []string{"*.bilibili.com", "*.cn", "full:ip.sb", "keyword:baidu"},
		BypassDNS:     []string{directDNSAddr},
	}); err != nil {
		t.Fatalf("ApplyExitNodeOptions: %v", err)
	}

	stCli := engCli.Status()
	if len(stCli.ExitBypassDomains) != 4 || len(stCli.ExitBypassDNS) != 1 || stCli.ExitBypassDNS[0] != directDNSAddr {
		t.Fatalf("Status() direct bypass fields mismatch: %+v", stCli)
	}

	// A. MagicDNS overlay names stay authoritative locally (zero upstream DNS hits).
	overlayReply := queryTUNUDP(t, cliTUN, cliIP, dns.MagicDNSIPv4, 53000, 53,
		buildDNSQueryForHost(t, 1, "exit-gw.ack.internal", dnsmessage.TypeA))
	if got := parseFirstAnswerIP(t, overlayReply); got != exitOverlayIP {
		t.Fatalf("MagicDNS overlay host = %s, want %s", got, exitOverlayIP)
	}
	if directDNSHits.Load() != 0 || exitDNSHits.Load() != 0 {
		t.Fatalf("overlay MagicDNS leaked upstream: direct=%d exit=%d", directDNSHits.Load(), exitDNSHits.Load())
	}

	// B. Matched domains resolve via Direct DNS (NOT Exit DNS) and populate directBypassIPCache.
	matchedCases := []struct {
		host   string
		wantIP string
	}{
		{"www.bilibili.com", "203.0.113.10"},
		{"www.gov.cn", "203.0.113.11"},
		{"ip.sb", "203.0.113.12"},
		{"pan-baidu-cdn.net", "203.0.113.13"},
	}
	for idx, tc := range matchedCases {
		reply := queryTUNUDP(t, cliTUN, cliIP, dns.MagicDNSIPv4, uint16(53100+idx), 53,
			buildDNSQueryForHost(t, uint16(10+idx), tc.host, dnsmessage.TypeA))
		if got := parseFirstAnswerIP(t, reply); got != netip.MustParseAddr(tc.wantIP) {
			t.Fatalf("DNS %s = %s, want %s", tc.host, got, tc.wantIP)
		}
	}
	if directDNSHits.Load() != 4 || exitDNSHits.Load() != 0 {
		t.Fatalf("expected 4 direct DNS hits and 0 exit DNS hits, got direct=%d exit=%d", directDNSHits.Load(), exitDNSHits.Load())
	}

	// C. Unmatched domains (and subdomain of full:ip.sb) resolve via Exit Node DNS.
	for idx, tc := range []struct {
		host   string
		wantIP string
	}{
		{"www.google.com", "198.51.100.88"},
		{"sub.ip.sb", "198.51.100.89"},
	} {
		reply := queryTUNUDP(t, cliTUN, cliIP, dns.MagicDNSIPv4, uint16(53200+idx), 53,
			buildDNSQueryForHost(t, uint16(20+idx), tc.host, dnsmessage.TypeA))
		if got := parseFirstAnswerIP(t, reply); got != netip.MustParseAddr(tc.wantIP) {
			t.Fatalf("Exit DNS %s = %s, want %s", tc.host, got, tc.wantIP)
		}
	}
	if directDNSHits.Load() != 4 || exitDNSHits.Load() != 2 {
		t.Fatalf("expected direct=4 exit=2 DNS hits, got direct=%d exit=%d", directDNSHits.Load(), exitDNSHits.Load())
	}

	// D. Subsequent UDP & TCP traffic to cached bypassed IP (203.0.113.10) flows via directBypassGw!
	biliIP := netip.MustParseAddr("203.0.113.10")
	udpResp := queryTUNUDP(t, cliTUN, cliIP, biliIP, 41000, 443, []byte("danmaku"))
	if string(udpResp) != "DIRECT-UDP:danmaku" || directUDPHits.Load() != 1 || exitUDPHits.Load() != 0 {
		t.Fatalf("expected direct UDP for bilibili IP, got %q (direct=%d exit=%d)", string(udpResp), directUDPHits.Load(), exitUDPHits.Load())
	}
	tcpResp := roundTripTUNTCP(t, cliTUN, cliIP, biliIP, 42000, 443, []byte("video-stream"))
	if string(tcpResp) != "DIRECT-TCP:video-stream" || directTCPHits.Load() != 1 || exitTCPHits.Load() != 0 {
		t.Fatalf("expected direct TCP for bilibili IP, got %q (direct=%d exit=%d)", string(tcpResp), directTCPHits.Load(), exitTCPHits.Load())
	}

	// E. Traffic to unmatched domain IP (198.51.100.88) still routes through the Exit Node tunnel!
	googleIP := netip.MustParseAddr("198.51.100.88")
	exitUDPResp := queryTUNUDP(t, cliTUN, cliIP, googleIP, 41001, 443, []byte("search"))
	if string(exitUDPResp) != "EXIT-UDP:search" || exitUDPHits.Load() != 1 || directUDPHits.Load() != 1 {
		t.Fatalf("expected exit UDP for google IP, got %q (direct=%d exit=%d)", string(exitUDPResp), directUDPHits.Load(), exitUDPHits.Load())
	}
	exitTCPResp := roundTripTUNTCP(t, cliTUN, cliIP, googleIP, 42001, 443, []byte("https-get"))
	if string(exitTCPResp) != "EXIT-TCP:https-get" || exitTCPHits.Load() != 1 || directTCPHits.Load() != 1 {
		t.Fatalf("expected exit TCP for google IP, got %q (direct=%d exit=%d)", string(exitTCPResp), directTCPHits.Load(), exitTCPHits.Load())
	}

	// F. OpenWrt / Router LAN transit UDP:53 DNS query to external resolver 8.8.8.8:53
	// for live.bilibili.com is split-resolved directly and caches 203.0.113.55!
	extResolver := netip.MustParseAddr("8.8.8.8")
	transitReply := queryTUNUDP(t, cliTUN, cliIP, extResolver, 53300, 53,
		buildDNSQueryForHost(t, 99, "live.bilibili.com", dnsmessage.TypeA))
	liveIP := parseFirstAnswerIP(t, transitReply)
	if liveIP != netip.MustParseAddr("203.0.113.55") || directDNSHits.Load() != 5 {
		t.Fatalf("transit UDP:53 got %s, directDNSHits=%d", liveIP, directDNSHits.Load())
	}
	liveUDPResp := queryTUNUDP(t, cliTUN, cliIP, liveIP, 41002, 8080, []byte("live-pkt"))
	if string(liveUDPResp) != "DIRECT-UDP:live-pkt" {
		t.Fatalf("expected direct UDP after transit DNS cache, got %q", string(liveUDPResp))
	}

	// G. Clearing exitBypassDomains immediately flushes cached bypass IPs and restores Exit Node routing!
	if err := engCli.ApplyExitNodeOptions(engine.ExitNodeOptions{
		KeepTarget:    true,
		BypassDomains: []string{},
	}); err != nil {
		t.Fatalf("clear BypassDomains: %v", err)
	}
	if len(engCli.Status().ExitBypassDomains) != 0 {
		t.Fatalf("expected empty ExitBypassDomains after clear, got %v", engCli.Status().ExitBypassDomains)
	}
	afterClearResp := queryTUNUDP(t, cliTUN, cliIP, biliIP, 41003, 443, []byte("after-clear"))
	if string(afterClearResp) != "EXIT-UDP:after-clear" {
		t.Fatalf("expected cached bypass IP to flush and route via Exit Node after clear, got %q", string(afterClearResp))
	}
}

func TestExitDirectBypassCIDRAndOverlaySubnetSafety(t *testing.T) {
	tmp := t.TempDir()
	st, err := store.NewFileStore(filepath.Join(tmp, "center", "state.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pak, err := st.CreatePreAuthKey("bypass-e2e", true, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	ctrlSrv := control.NewServer(control.Config{
		AdminToken: "adm_test",
		PublicHost: "10.0.0.100",
		RelayAddr:  "10.0.0.100:8080",
	}, st)
	httpCli := &http.Client{Transport: &memRoundTripper{handler: ctrlSrv.Handler()}}
	relayDial := makeRelayDialer(ctrlSrv.Relay())
	udpSw := newMemUDPSwitch()

	directDNSAddr, directDNSHits := startSelectiveMockUDPDNS(t, map[string]netip.Addr{
		"www.baidu.com": netip.MustParseAddr("110.242.68.66"),
	})
	directUDPAddr, directUDPHits := startTaggedUDPEcho(t, "BYPASS-DIRECT:")
	exitUDPAddr, exitUDPHits := startTaggedUDPEcho(t, "GLOBAL-EXIT:")
	subnetUDPAddr, subnetUDPHits := startTaggedUDPEcho(t, "CORP-SUBNET:")
	var exitDNSHits atomic.Int64

	// 1. Exit Node (0.0.0.0/0).
	exitState, _ := state.LoadOrCreate(filepath.Join(tmp, "exit.json"))
	engExit, err := engine.New(engine.Options{
		State:          exitState,
		TUN:            tun.NewMemoryDevice("ack-exit", tun.DefaultMTU),
		UDPConn:        udpSw.Listen("198.51.100.10:51820"),
		HTTPClient:     httpCli,
		RelayDial:      relayDial,
		ExitForwarding: kernelforward.ModeUserspace,
		ExitDNSQuery: func(_ context.Context, query []byte) ([]byte, error) {
			exitDNSHits.Add(1)
			return buildDNSReplyA(query, netip.MustParseAddr("140.82.121.4"), 120)
		},
		GatewayUDPDial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, exitUDPAddr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer engExit.Close()
	exitNM, err := engExit.Up(context.Background(), engine.UpRequest{
		ServerURL:        "http://127.0.0.1:8080",
		AuthKey:          pak.Key,
		Hostname:         "exit-gw",
		AdvertisedRoutes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
	})
	if err != nil {
		t.Fatal(err)
	}
	approveNodeRoutes(t, httpCli, exitNM.Self.ID, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")})

	// 2. Corporate Subnet Router advertising 14.215.177.0/24 (inside broader 14.215.0.0/16 ExitBypass!).
	// Owner-approved subnet routes MUST take priority and NEVER be hijacked by ExitBypass!
	subState, _ := state.LoadOrCreate(filepath.Join(tmp, "subnet.json"))
	subTUN := tun.NewMemoryDevice("ack-sub", tun.DefaultMTU)
	engSub, err := engine.New(engine.Options{
		State:          subState,
		TUN:            subTUN,
		UDPConn:        udpSw.Listen("198.51.100.30:51820"),
		HTTPClient:     httpCli,
		RelayDial:      relayDial,
		ExitForwarding: kernelforward.ModeUserspace,
		GatewayUDPDial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, subnetUDPAddr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer engSub.Close()
	approvedSubnet := netip.MustParsePrefix("14.215.177.0/24")
	subNM, err := engSub.Up(context.Background(), engine.UpRequest{
		ServerURL:        "http://127.0.0.1:8080",
		AuthKey:          pak.Key,
		Hostname:         "corp-router",
		AdvertisedRoutes: []netip.Prefix{approvedSubnet},
	})
	if err != nil {
		t.Fatal(err)
	}
	approveNodeRoutes(t, httpCli, subNM.Self.ID, []netip.Prefix{approvedSubnet})

	// 3. Client Node with explicit ExitBypass CIDRs and ExitBypassDomains.
	cliState, _ := state.LoadOrCreate(filepath.Join(tmp, "client.json"))
	cliTUN := tun.NewMemoryDevice("ack-cli", tun.DefaultMTU)
	engCli, err := engine.New(engine.Options{
		State:          cliState,
		TUN:            cliTUN,
		UDPConn:        udpSw.Listen("198.51.100.20:51820"),
		HTTPClient:     httpCli,
		RelayDial:      relayDial,
		ExitForwarding: kernelforward.ModeUserspace,
		GatewayUDPDial: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address == directDNSAddr {
				return (&net.Dialer{}).DialContext(ctx, network, address)
			}
			return (&net.Dialer{}).DialContext(ctx, network, directUDPAddr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer engCli.Close()

	cliNM, err := engCli.Up(context.Background(), engine.UpRequest{
		ServerURL:         "http://127.0.0.1:8080",
		AuthKey:           pak.Key,
		Hostname:          "bypass-laptop",
		ExitNode:          "exit-gw",
		ExitBypass:        []string{"223.5.5.0/24", "14.215.0.0/16"},
		ExitBypassDomains: []string{"baidu.com"},
		ExitBypassDNS:     []string{directDNSAddr},
	})
	if err != nil {
		t.Fatal(err)
	}
	cliIP := cliNM.Self.IPv4

	pingCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := engCli.PingPeer(pingCtx, "exit-gw"); err != nil {
		t.Fatalf("PingPeer(exit-gw): %v", err)
	}
	if _, err := engCli.PingPeer(pingCtx, "corp-router"); err != nil {
		t.Fatalf("PingPeer(corp-router): %v", err)
	}

	// A. Explicit ExitBypass CIDR traffic routes directly without needing any prior DNS query!
	directIP := netip.MustParseAddr("223.5.5.5")
	gotDirect := queryTUNUDP(t, cliTUN, cliIP, directIP, 45000, 443, []byte("alidns-https"))
	if string(gotDirect) != "BYPASS-DIRECT:alidns-https" || directUDPHits.Load() != 1 || exitUDPHits.Load() != 0 {
		t.Fatalf("expected explicit bypass IP direct without prior DNS, got %q (direct=%d exit=%d)", string(gotDirect), directUDPHits.Load(), exitUDPHits.Load())
	}

	// B. Non-bypassed public IP (1.1.1.1) still routes through the Exit Node!
	foreignIP := netip.MustParseAddr("1.1.1.1")
	gotGlobal := queryTUNUDP(t, cliTUN, cliIP, foreignIP, 45001, 443, []byte("cf-https"))
	if string(gotGlobal) != "GLOBAL-EXIT:cf-https" || exitUDPHits.Load() != 1 {
		t.Fatalf("expected non-bypassed IP via exit node, got %q", string(gotGlobal))
	}

	// C. Configured domain (www.baidu.com) resolves via Direct DNS, while github.com resolves via Exit DNS!
	_ = queryTUNUDP(t, cliTUN, cliIP, dns.MagicDNSIPv4, 53400, 53,
		buildDNSQueryForHost(t, 31, "www.baidu.com", dnsmessage.TypeA))
	_ = queryTUNUDP(t, cliTUN, cliIP, dns.MagicDNSIPv4, 53401, 53,
		buildDNSQueryForHost(t, 32, "github.com", dnsmessage.TypeA))
	if directDNSHits.Load() != 1 || exitDNSHits.Load() != 1 {
		t.Fatalf("expected baidu->direct(1) and github->exit(1), got direct=%d exit=%d", directDNSHits.Load(), exitDNSHits.Load())
	}

	// D. Owner-approved subnet route (14.215.177.39 in 14.215.177.0/24) MUST route to corp-router, NEVER hijacked by ExitBypass!
	gotSubnet := queryTUNUDP(t, cliTUN, cliIP, netip.MustParseAddr("14.215.177.39"), 45002, 8443, []byte("intranet"))
	if string(gotSubnet) != "CORP-SUBNET:intranet" || subnetUDPHits.Load() != 1 {
		t.Fatalf("expected Owner-approved subnet route to take precedence over ExitBypass, got %q", string(gotSubnet))
	}

	// E. Overlay peer IP traffic MUST deliver straight to the peer's TUN, NEVER hijacked by ExitBypass!
	peerPkt := pktutil.BuildUDPPacket(cliIP, subNM.Self.IPv4, 45003, 9000, []byte("overlay-msg"))
	if err := cliTUN.InjectOutbound(peerPkt); err != nil {
		t.Fatal(err)
	}
	select {
	case raw := <-subTUN.ReceiveInbound():
		if !bytes.Equal(raw, peerPkt) {
			t.Fatal("overlay packet payload mismatch")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("overlay peer packet was not delivered directly to peer TUN")
	}

	// F. Clearing ExitBypass restores Exit Node routing for 223.5.5.5.
	if err := engCli.ApplyExitNodeOptions(engine.ExitNodeOptions{KeepTarget: true, Bypass: []string{}}); err != nil {
		t.Fatal(err)
	}
	gotAfterOff := queryTUNUDP(t, cliTUN, cliIP, directIP, 45004, 443, []byte("after-clear"))
	if string(gotAfterOff) != "GLOBAL-EXIT:after-clear" {
		t.Fatalf("expected IP to route via exit after Bypass clear, got %q", string(gotAfterOff))
	}
	_ = io.Discard
}
