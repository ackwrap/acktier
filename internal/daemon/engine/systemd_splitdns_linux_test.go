//go:build linux

package engine_test

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/dns"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

const physicalDNSAnswer = "198.51.100.53"

var (
	physicalDNSIP = netip.MustParseAddr("192.0.2.53")
	physicalDNSv6 = netip.MustParseAddr("2001:db8:1::53")
)

type physicalDNSFixture struct {
	queryLog string
}

func startPhysicalDNS(t *testing.T, ctx context.Context, ip func(...string)) *physicalDNSFixture {
	t.Helper()
	const ns = "test-acktier-dns"
	ip("netns", "add", ns)
	t.Cleanup(func() {
		if out, err := exec.Command("ip", "netns", "del", ns).CombinedOutput(); err != nil {
			t.Errorf("delete physical DNS namespace: %v: %s", err, out)
		}
	})
	ip("link", "set", "test-dns", "netns", ns)
	ip("-n", ns, "link", "set", "lo", "up")
	ip("-n", ns, "link", "set", "test-dns", "up")
	ip("-n", ns, "addr", "add", "192.0.2.53/24", "dev", "test-dns")
	ip("-6", "addr", "add", "2001:db8:1::2/64", "dev", "test-uplink", "nodad")
	ip("-n", ns, "-6", "addr", "add", "2001:db8:1::53/64", "dev", "test-dns", "nodad")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	fixture := &physicalDNSFixture{queryLog: filepath.Join(t.TempDir(), "queries")}
	server := exec.CommandContext(ctx, "ip", "netns", "exec", ns, exe, "-test.run=^TestLinuxPhysicalDNSPeer$")
	server.Env = append(os.Environ(), "ACKTIER_TEST_PHYSICAL_DNS_PEER="+fixture.queryLog)
	server.Stderr = os.Stderr
	ready, err := server.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Process.Kill(); _ = server.Wait() })
	readyLine, err := bufio.NewReader(ready).ReadString('\n')
	if err != nil || readyLine != "ready\n" {
		t.Fatalf("physical DNS peer did not start: %q (%v)", readyLine, err)
	}
	fixture.configureDomain(t, ctx, "~corp.example")
	return fixture
}

// The physical resolver's UDP server runs in a separate network namespace.
func TestLinuxPhysicalDNSPeer(t *testing.T) {
	logFile := os.Getenv("ACKTIER_TEST_PHYSICAL_DNS_PEER")
	if logFile == "" || os.Getenv("ACKTIER_TEST_SYSTEMD_RESOLVED") != "1" {
		t.Skip("fixture subprocess")
	}
	log, err := os.Create(logFile)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	for _, address := range []string{":53", ":853"} {
		udp, err := net.ListenPacket("udp", address)
		if err != nil {
			t.Fatal(err)
		}
		defer udp.Close()
		tcp, err := net.Listen("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		defer tcp.Close()
		go servePhysicalDNS(udp, log)
	}
	fmt.Println("ready")
	select {}
}

func servePhysicalDNS(conn net.PacketConn, log *os.File) {
	var buf [2048]byte
	for {
		n, addr, err := conn.ReadFrom(buf[:])
		if err != nil {
			return
		}
		var msg dnsmessage.Message
		if err := msg.Unpack(buf[:n]); err != nil || msg.Response || len(msg.Questions) != 1 {
			continue
		}
		if _, err := log.WriteString("\n"); err != nil {
			return
		}
		msg.Response = true
		msg.RecursionAvailable = true
		msg.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: msg.Questions[0].Name, Class: dnsmessage.ClassINET},
			Body:   &dnsmessage.AResource{A: netip.MustParseAddr(physicalDNSAnswer).As4()},
		}}
		reply, err := msg.Pack()
		if err == nil {
			_, _ = conn.WriteTo(reply, addr)
		}
	}
}

func (f *physicalDNSFixture) count(t *testing.T) int {
	t.Helper()
	raw, err := os.ReadFile(f.queryLog)
	if err != nil {
		t.Fatal(err)
	}
	return len(raw)
}

func (*physicalDNSFixture) configureDomain(t *testing.T, ctx context.Context, domains ...string) {
	t.Helper()
	for _, args := range [][]string{
		{"dns", "test-uplink", physicalDNSIP.String()},
		{"default-route", "test-uplink", "no"},
		{"dnssec", "test-uplink", "no"},
		{"dnsovertls", "test-uplink", "no"},
		append([]string{"domain", "test-uplink"}, domains...),
	} {
		if out, err := exec.CommandContext(ctx, "resolvectl", args...).CombinedOutput(); err != nil {
			t.Fatalf("resolvectl %v: %v: %s", args, err, out)
		}
	}
}

func resolvedQuery(ctx context.Context, name string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "resolvectl", "--type=A", "--protocol=dns", "--cache=no", "query", name).CombinedOutput()
	return string(out), err
}

func (f *physicalDNSFixture) expectAnswer(t *testing.T, ctx context.Context, query, answer string) {
	t.Helper()
	if out, err := resolvedQuery(ctx, query); err != nil || !strings.Contains(out, answer) {
		t.Fatalf("systemd-resolved lookup of %s = %q (%v), want %s; physical DNS packets = %d", query, out, err, answer, f.count(t))
	}
}

func (f *physicalDNSFixture) checkCapture(t *testing.T, ctx context.Context, tunnel, exitAnswer string, wait func(func() bool)) {
	t.Helper()
	out, err := exec.CommandContext(ctx, "ip", "route", "get", physicalDNSIP.String(), "ipproto", "tcp", "dport", "22").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "dev test-uplink") {
		t.Fatalf("LAN access lost for non-DNS traffic: %s (%v)", out, err)
	}
	before := f.count(t)
	f.expectAnswer(t, ctx, "captured.corp.example.", exitAnswer)

	query, err := (&dnsmessage.Message{
		Header: dnsmessage.Header{RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name: dnsmessage.MustNewName("direct.corp.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
		}},
	}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	bound := &net.Dialer{Timeout: time.Second, Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		if e := c.Control(func(fd uintptr) { err = unix.BindToDevice(int(fd), "test-uplink") }); e != nil {
			return e
		}
		return err
	}}
	var endpoints []string
	for _, address := range []netip.Addr{physicalDNSIP, physicalDNSv6} {
		for _, port := range []uint16{53, 853} {
			endpoint := netip.AddrPortFrom(address, port).String()
			endpoints = append(endpoints, endpoint)
			if _, err := dns.Exchange(ctx, query, []string{endpoint}, bound.DialContext); err == nil {
				t.Fatalf("unmarked UDP query reached physical DNS at %s", endpoint)
			}
			if conn, err := bound.DialContext(ctx, "tcp", endpoint); err == nil {
				_ = conn.Close()
				t.Fatalf("unmarked TCP connection reached physical DNS at %s", endpoint)
			}
		}
	}

	f.configureDomain(t, ctx, "~corp.example", "~new.corp.example")
	wait(func() bool {
		out, err := exec.CommandContext(ctx, "resolvectl", "domain", tunnel).CombinedOutput()
		return err == nil && strings.Contains(string(out), "~new.corp.example")
	})
	f.expectAnswer(t, ctx, "after-refresh.new.corp.example.", exitAnswer)
	if got := f.count(t); got != before {
		t.Fatalf("exit DNS leaked %d queries to the physical resolver despite LAN bypass", got-before)
	}
	t.Log("exit active with LAN bypass: scoped DNS used MagicDNS; unmarked IPv4/IPv6 UDP and TCP on ports 53/853 could not reach the physical resolver")

	marked := underlay.New(tunnel)
	if _, err := marked.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if err := marked.Activate(); err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range endpoints {
		if _, err := dns.Exchange(ctx, query, []string{endpoint}, marked.DialContext); err != nil {
			t.Fatalf("marked UDP query could not reach physical DNS at %s: %v", endpoint, err)
		}
		conn, err := marked.DialContext(ctx, "tcp", endpoint)
		if err != nil {
			t.Fatalf("marked TCP socket could not reach physical DNS at %s: %v", endpoint, err)
		}
		_ = conn.Close()
	}
	if got := f.count(t); got != before+len(endpoints) {
		t.Fatalf("physical resolver received %d queries, want %d marked queries", got-before, len(endpoints))
	}
}
