package mobilevpn

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/gossip"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/protocol"
)

func TestMobileP2PInitStartInviteExportAndOfflineRecoveryImport(t *testing.T) {
	broker := newLoopbackMQTTBroker(t)
	defer broker.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Pure Status() on a fresh directory must not create node.json.
	adminDir := t.TempDir()
	admin := New(adminDir)
	initSt, err := admin.Status()
	if err != nil {
		t.Fatalf("initial Status: %v", err)
	}
	if initSt.Ready || initSt.NetworkMode != "" || initSt.Decentralized != nil {
		t.Fatalf("unexpected initial status: %+v", initSt)
	}
	if _, err := os.Stat(admin.statePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Status() should not create state file, got err=%v", err)
	}

	// 2. Offline P2PInit before VPN is started.
	p2pSt, err := admin.P2PInit(ctx, client.DecentralizedInitRequest{
		Hostname: "mobile-admin",
		AutoIPv6: true,
		Relays:   []string{broker.URL()},
	})
	if err != nil {
		t.Fatalf("offline P2PInit: %v", err)
	}
	if !p2pSt.Enabled || !p2pSt.IsAdmin || p2pSt.NetworkID == "" || p2pSt.PolicyVersion != 1 {
		t.Fatalf("unexpected offline P2PInit status: %+v", p2pSt)
	}

	// 3. Offline Status() reports Ready=true and NetworkMode="decentralized".
	st, err := admin.Status()
	if err != nil {
		t.Fatalf("offline Status after P2PInit: %v", err)
	}
	if !st.Ready || st.Running || st.NetworkMode != "decentralized" || st.Decentralized == nil {
		t.Fatalf("unexpected offline status after P2PInit: %+v", st)
	}
	if !st.Decentralized.Enabled || !st.Decentralized.IsAdmin || st.Decentralized.NetworkID != p2pSt.NetworkID || st.Decentralized.PolicyVersion != 1 {
		t.Fatalf("unexpected offline decentralized status: %+v", st.Decentralized)
	}

	// Live-only operations must return ErrNotRunning while stopped.
	if _, err := admin.P2PInvite(5*time.Minute, false); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("offline P2PInvite err = %v, want ErrNotRunning", err)
	}
	if _, err := admin.P2PApprove(st.NodeKey); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("offline P2PApprove err = %v, want ErrNotRunning", err)
	}
	if _, err := admin.P2PRevoke(st.NodeKey); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("offline P2PRevoke err = %v, want ErrNotRunning", err)
	}

	// Offline recovery export should already work before Start().
	offlineBlob, err := admin.P2PRecoveryExport("offline-secret-pass")
	if err != nil {
		t.Fatalf("offline P2PRecoveryExport: %v", err)
	}
	if !json.Valid(offlineBlob) {
		t.Fatalf("offline recovery export is not valid JSON: %s", string(offlineBlob))
	}

	// 4. Start() resumes decentralized mesh without any Center server.
	if err := admin.Start(ctx); err != nil {
		t.Fatalf("admin Start in decentralized mode: %v", err)
	}
	defer func() { _ = admin.Stop() }()

	liveSt, err := admin.Status()
	if err != nil {
		t.Fatalf("live Status: %v", err)
	}
	if !liveSt.Ready || !liveSt.Running || !liveSt.Authorized || liveSt.NetworkMode != "decentralized" || liveSt.Decentralized == nil {
		t.Fatalf("unexpected live status: %+v", liveSt)
	}
	if liveSt.Interface == nil || !liveSt.Interface.IPv4.IsValid() || !liveSt.Interface.IPv6.IsValid() {
		t.Fatalf("expected valid IPv4+IPv6 interface in decentralized admin mode, got %+v", liveSt.Interface)
	}

	// 5. P2PInvite on running admin mints a valid acktier-p2p://v1/ URI.
	invResp, err := admin.P2PInvite(10*time.Minute, false)
	if err != nil {
		t.Fatalf("live P2PInvite: %v", err)
	}
	if !strings.HasPrefix(invResp.URI, gossip.InviteSchemePrefix) || invResp.JoinCode == "" || invResp.NetworkID != p2pSt.NetworkID {
		t.Fatalf("unexpected invite response: %+v", invResp)
	}
	if _, err := gossip.DecodeInvite(invResp.URI, time.Now().UTC()); err != nil {
		t.Fatalf("DecodeInvite failed: %v", err)
	}

	// 6. Offline P2PJoin on a second controller -> Start() -> Admin P2PApprove -> P2PRevoke.
	memberDir := t.TempDir()
	member := New(memberDir)
	memberJoinSt, err := member.P2PJoin(ctx, client.DecentralizedJoinRequest{
		Invite:   invResp.URI,
		Hostname: "mobile-peer",
	})
	if err != nil {
		t.Fatalf("offline P2PJoin: %v", err)
	}
	if !memberJoinSt.Enabled || memberJoinSt.IsAdmin || !memberJoinSt.PendingApproval || memberJoinSt.NetworkID != p2pSt.NetworkID {
		t.Fatalf("unexpected offline P2PJoin status: %+v", memberJoinSt)
	}
	memberOffSt, err := member.Status()
	if err != nil {
		t.Fatalf("member offline Status: %v", err)
	}
	if !memberOffSt.Ready || memberOffSt.NetworkMode != "decentralized" || memberOffSt.Decentralized == nil || !memberOffSt.Decentralized.PendingApproval {
		t.Fatalf("unexpected member offline status: %+v", memberOffSt)
	}

	if err := member.Start(ctx); err != nil {
		t.Fatalf("member Start: %v", err)
	}
	defer func() { _ = member.Stop() }()

	// Wait for admin to receive the member's pending join request over the loopback broker.
	deadline := time.Now().Add(8 * time.Second)
	for {
		ds, err := admin.P2PStatus()
		if err != nil {
			t.Fatalf("admin P2PStatus: %v", err)
		}
		if len(ds.PendingJoins) == 1 && ds.PendingJoins[0].NodeKey.String() == memberOffSt.NodeKey {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for pending join on admin; got %+v", ds.PendingJoins)
		}
		time.Sleep(50 * time.Millisecond)
	}

	approvedSt, err := admin.P2PApprove(memberOffSt.NodeKey)
	if err != nil {
		t.Fatalf("admin P2PApprove: %v", err)
	}
	if approvedSt.PolicyVersion != 2 || len(approvedSt.PendingJoins) != 0 {
		t.Fatalf("unexpected status after P2PApprove: %+v", approvedSt)
	}

	revokedSt, err := admin.P2PRevoke(memberOffSt.NodeKey)
	if err != nil {
		t.Fatalf("admin P2PRevoke: %v", err)
	}
	if revokedSt.PolicyVersion != 3 {
		t.Fatalf("expected policy version 3 after revoke, got %+v", revokedSt)
	}

	// 7. Live P2PRecoveryExport -> Offline P2PRecoveryImport on a fresh controller -> Start().
	liveBlob, err := admin.P2PRecoveryExport("live-recovery-pass")
	if err != nil {
		t.Fatalf("live P2PRecoveryExport: %v", err)
	}

	recoveredDir := t.TempDir()
	recovered := New(recoveredDir)
	recSt, err := recovered.P2PRecoveryImport(ctx, client.DecentralizedRecoveryImportRequest{
		Recovery:   liveBlob,
		Passphrase: "live-recovery-pass",
		Hostname:   "mobile-recovered-admin",
		AutoIPv6:   true,
		Relays:     []string{broker.URL()},
		MinVersion: 5,
	})
	if err != nil {
		t.Fatalf("offline P2PRecoveryImport: %v", err)
	}
	if !recSt.Enabled || !recSt.IsAdmin || recSt.NetworkID != p2pSt.NetworkID || recSt.PolicyVersion != 5 {
		t.Fatalf("unexpected recovered status: %+v", recSt)
	}

	recOffSt, err := recovered.Status()
	if err != nil {
		t.Fatalf("recovered offline Status: %v", err)
	}
	if !recOffSt.Ready || recOffSt.NetworkMode != "decentralized" || recOffSt.Decentralized == nil || !recOffSt.Decentralized.IsAdmin {
		t.Fatalf("unexpected recovered controller status: %+v", recOffSt)
	}

	if err := recovered.Start(ctx); err != nil {
		t.Fatalf("recovered Start: %v", err)
	}
	defer func() { _ = recovered.Stop() }()

	recLiveSt, err := recovered.Status()
	if err != nil {
		t.Fatalf("recovered live Status: %v", err)
	}
	if !recLiveSt.Running || !recLiveSt.Authorized || recLiveSt.NetworkMode != "decentralized" || recLiveSt.Decentralized == nil || recLiveSt.Decentralized.PolicyVersion != 5 {
		t.Fatalf("unexpected recovered live status: %+v", recLiveSt)
	}
}

func TestDecodeRecoveryBundleFormats(t *testing.T) {
	obj := []byte(`{"version":1,"networkId":"net-1"}`)
	got, err := DecodeRecoveryBundle(json.RawMessage(obj))
	if err != nil || !bytes.Equal(got, obj) {
		t.Fatalf("object decode = %q, %v", got, err)
	}

	b64Quoted, _ := json.Marshal(base64.StdEncoding.EncodeToString(obj))
	got, err = DecodeRecoveryBundle(json.RawMessage(b64Quoted))
	if err != nil || !bytes.Equal(got, obj) {
		t.Fatalf("base64 decode = %q, %v", got, err)
	}

	strQuoted, _ := json.Marshal(string(obj))
	got, err = DecodeRecoveryBundle(json.RawMessage(strQuoted))
	if err != nil || !bytes.Equal(got, obj) {
		t.Fatalf("string decode = %q, %v", got, err)
	}

	if _, err := DecodeRecoveryBundle(nil); err == nil {
		t.Fatal("expected error for nil recovery bundle")
	}
	if _, err := DecodeRecoveryBundle(json.RawMessage("null")); err == nil {
		t.Fatal("expected error for null recovery bundle")
	}
}

// loopbackMQTTBroker is a minimal in-memory MQTT 3.1.1 over WebSocket broker
// used to test decentralized mobilevpn Start() without external network access.
type loopbackMQTTBroker struct {
	server  *httptest.Server
	mu      sync.Mutex
	clients map[*loopbackMQTTClient]struct{}
	wg      sync.WaitGroup
}

type loopbackMQTTClient struct {
	conn    net.Conn
	writeMu sync.Mutex
	subs    map[string]struct{}
}

func (c *loopbackMQTTClient) send(pkt []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := c.conn.Write(pkt)
	_ = c.conn.SetWriteDeadline(time.Time{})
	return err
}

func newLoopbackMQTTBroker(t *testing.T) *loopbackMQTTBroker {
	t.Helper()
	b := &loopbackMQTTBroker{
		clients: make(map[*loopbackMQTTClient]struct{}),
	}
	b.server = httptest.NewServer(http.HandlerFunc(b.serveHTTP))
	return b
}

func (b *loopbackMQTTBroker) URL() string {
	return "ws://" + b.server.Listener.Addr().String() + "/mqtt"
}

func (b *loopbackMQTTBroker) Close() {
	b.mu.Lock()
	for c := range b.clients {
		_ = c.conn.Close()
	}
	b.mu.Unlock()
	b.server.Close()
	b.wg.Wait()
}

func (b *loopbackMQTTBroker) serveHTTP(w http.ResponseWriter, r *http.Request) {
	wsKey := r.Header.Get("Sec-WebSocket-Key")
	if wsKey == "" || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "websocket upgrade required", http.StatusBadRequest)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	rawConn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	accept := protocol.ComputeWebSocketAccept(wsKey)
	resp := fmt.Sprintf(
		"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\nSec-WebSocket-Protocol: mqtt\r\n\r\n",
		accept,
	)
	if _, err := brw.WriteString(resp); err != nil || brw.Flush() != nil {
		_ = rawConn.Close()
		return
	}
	var br *bufio.Reader
	if brw.Reader != nil && brw.Reader.Buffered() > 0 {
		br = brw.Reader
	}
	cli := &loopbackMQTTClient{
		conn: protocol.NewWebSocketConn(rawConn, br, false),
		subs: make(map[string]struct{}),
	}
	b.wg.Add(1)
	go b.handleClient(cli)
}

func (b *loopbackMQTTBroker) handleClient(c *loopbackMQTTClient) {
	defer b.wg.Done()
	defer func() {
		b.mu.Lock()
		delete(b.clients, c)
		b.mu.Unlock()
		_ = c.conn.Close()
	}()

	pktType, _, _, err := readTestMQTTPacket(c.conn)
	if err != nil || pktType != 1 { // CONNECT
		return
	}
	if err := c.send([]byte{2 << 4, 0x02, 0x00, 0x00}); err != nil { // CONNACK
		return
	}

	b.mu.Lock()
	b.clients[c] = struct{}{}
	b.mu.Unlock()

	for {
		pktType, flags, body, err := readTestMQTTPacket(c.conn)
		if err != nil {
			return
		}
		switch pktType {
		case 8: // SUBSCRIBE
			if len(body) < 2 {
				return
			}
			pktID := binary.BigEndian.Uint16(body[:2])
			pos := 2
			var rcs []byte
			for pos+2 <= len(body) {
				tLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
				pos += 2
				if pos+tLen+1 > len(body) {
					return
				}
				topic := string(body[pos : pos+tLen])
				pos += tLen + 1
				b.mu.Lock()
				c.subs[topic] = struct{}{}
				b.mu.Unlock()
				rcs = append(rcs, 0x00)
			}
			ackBody := binary.BigEndian.AppendUint16(nil, pktID)
			ackBody = append(ackBody, rcs...)
			if err := c.send(buildTestMQTTPacket(9<<4, ackBody)); err != nil {
				return
			}
		case 10: // UNSUBSCRIBE
			if len(body) < 2 {
				return
			}
			pktID := binary.BigEndian.Uint16(body[:2])
			if err := c.send([]byte{11 << 4, 0x02, byte(pktID >> 8), byte(pktID)}); err != nil {
				return
			}
		case 3: // PUBLISH
			if len(body) < 2 {
				return
			}
			tLen := int(binary.BigEndian.Uint16(body[:2]))
			if 2+tLen > len(body) {
				return
			}
			topic := string(body[2 : 2+tLen])
			pos := 2 + tLen
			if (flags>>1)&0x03 > 0 {
				if pos+2 > len(body) {
					return
				}
				pos += 2
			}
			payload := body[pos:]
			outBody := binary.BigEndian.AppendUint16(nil, uint16(len(topic)))
			outBody = append(outBody, topic...)
			outBody = append(outBody, payload...)
			outPkt := buildTestMQTTPacket(3<<4, outBody)

			b.mu.Lock()
			var targets []*loopbackMQTTClient
			for cli := range b.clients {
				if _, ok := cli.subs[topic]; ok {
					targets = append(targets, cli)
				}
			}
			b.mu.Unlock()
			for _, dst := range targets {
				_ = dst.send(outPkt)
			}
		case 12: // PINGREQ
			if err := c.send([]byte{13 << 4, 0x00}); err != nil {
				return
			}
		case 14: // DISCONNECT
			return
		}
	}
}

func readTestMQTTPacket(r io.Reader) (byte, byte, []byte, error) {
	var hdr [1]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, nil, err
	}
	pktType := hdr[0] >> 4
	flags := hdr[0] & 0x0f
	var remLen int
	mult := 1
	for i := 0; i < 4; i++ {
		var b [1]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, 0, nil, err
		}
		remLen += int(b[0]&0x7f) * mult
		if b[0]&0x80 == 0 {
			break
		}
		mult *= 128
	}
	body := make([]byte, remLen)
	if remLen > 0 {
		if _, err := io.ReadFull(r, body); err != nil {
			return 0, 0, nil, err
		}
	}
	return pktType, flags, body, nil
}

func buildTestMQTTPacket(header byte, body []byte) []byte {
	out := []byte{header}
	x := len(body)
	for {
		encoded := byte(x % 128)
		x /= 128
		if x > 0 {
			encoded |= 0x80
		}
		out = append(out, encoded)
		if x == 0 {
			break
		}
	}
	return append(out, body...)
}
