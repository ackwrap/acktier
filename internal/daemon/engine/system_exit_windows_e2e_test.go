//go:build windows

package engine_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/ackwrap/acktier/internal/daemon/dns"
	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/pkg/client"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func requireWindowsSystemExitTest(t *testing.T) {
	t.Helper()
	isSandbox := os.Getenv("ACKTIER_TEST_WINDOWS_SANDBOX") == "1" &&
		strings.EqualFold(os.Getenv("USERNAME"), "WDAGUtilityAccount")
	if !isSandbox && os.Getenv("ACKTIER_TEST_WINDOWS_EXIT") != "1" {
		t.Skip("requires an explicitly enabled native Windows exit test (ACKTIER_TEST_WINDOWS_EXIT=1)")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatal("native Windows exit tests require Administrator privileges")
	}
}

// windowsSandboxForwardsDNSToHost reports whether the current Windows container
// configures Dnscache (HvsiR_ResolverQuery) to forward DNS RPCs over hvsocket
// directly to the Hyper-V host, bypassing the guest's NRPT and network stack.
func windowsSandboxForwardsDNSToHost() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Containers`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	val, _, err := k.GetIntegerValue("SendDnsToHost")
	return err == nil && val != 0
}

func windowsPS(ctx context.Context, script string, extraEnv ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	const preamble = `$ErrorActionPreference = 'Stop'; [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); `
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", preamble+script)
	if len(extraEnv) > 0 {
		cmd.Env = append(cmd.Environ(), extraEnv...)
	}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func windowsAckTierNRPT(ctx context.Context) (string, error) {
	return windowsPS(ctx, `$rules = @(Get-DnsClientNrptRule | Where-Object {
  $_.Namespace -contains '.' -and $_.DisplayName -eq 'AckTier Exit DNS'
})
ConvertTo-Json -Depth 3 -Compress -InputObject $rules`)
}

func requireNoAckTierNRPT(t *testing.T, ctx context.Context) {
	t.Helper()
	if rules, err := windowsAckTierNRPT(ctx); err != nil || rules != "[]" {
		t.Fatalf("expected no AckTier NRPT rule: %q (%v)", rules, err)
	}
}

func TestWindowsSystemExitEndToEnd(t *testing.T) {
	requireWindowsSystemExitTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 95*time.Second)
	defer cancel()
	requireNoAckTierNRPT(t, ctx)

	ctrl := startSystemExitControl(t)
	cfg := client.DefaultNodeConfig("")
	cfg.InterfaceName = fmt.Sprintf("acktier-test-%d", os.Getpid())
	physicalDNS := underlay.PhysicalDNSServers(ctx, cfg.InterfaceName)
	physicalIfIndex := defaultPhysicalIPv4IfIndex(t, cfg.InterfaceName)

	device, err := tun.CreateOSDevice(cfg.InterfaceName, cfg.MTU)
	if err != nil {
		t.Fatalf("create native Wintun: %v", err)
	}
	system, ok := device.(tun.SystemDevice)
	if !ok {
		_ = device.Close()
		t.Fatal("Wintun does not implement system routing")
	}
	cfg.TUNMode = client.TUNCustom
	cfg.CustomTUN = &windowsDNSTraceDevice{SystemDevice: system, t: t}
	cfg.UDPListenAddr = "127.0.0.1:0"
	cfg.TCPListenAddr, cfg.HY2ListenAddr, cfg.AnyTLSListenAddr = "", "", ""
	cfg.EnableUPnP, cfg.EnableLANDiscovery = false, false
	cfg.NetMonitorInterval = 500 * time.Millisecond
	node, err := client.NewNode(cfg)
	if err != nil {
		_ = device.Close()
		t.Fatalf("create node with native Wintun: %v", err)
	}
	t.Cleanup(func() {
		if err := node.Close(); err != nil {
			t.Errorf("close Wintun node: %v", err)
		}
	})

	iface, err := net.InterfaceByName(cfg.InterfaceName)
	if err != nil {
		t.Fatal(err)
	}
	luid, err := winipcfg.LUIDFromIndex(uint32(iface.Index))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := node.Up(ctx, client.UpOptions{ServerURL: ctrl.url, AuthKey: ctrl.key, Hostname: "client"}); err != nil {
		t.Fatalf("register native Wintun node: %v", err)
	}
	dnsBefore := windowsAdapterDNS(t, luid)

	v4, v6 := netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("2001:db8:2525::9")
	gateway, nm := ctrl.startGateway(t, ctx, v4, v6)
	windowsWait(t, 8*time.Second, "both gateway routes approved", func() bool {
		peers := node.Status().Peers
		return len(peers) == 1 && len(peers[0].ApprovedRoutes) == 2
	})
	allowLAN := true
	if err := node.SetExitNodeOptions(nm.Self.Name, &allowLAN); err != nil {
		t.Fatalf("enable native Windows exit: %v", err)
	}
	checkWindowsSplitRoutes(t, iface.Index, true)
	// Reconcile the actual OS state; this deliberately leaves the daemon's
	// in-memory route ownership untouched.
	v4Split := netip.MustParsePrefix("128.0.0.0/1")
	v6Split := netip.MustParsePrefix("8000::/1")
	if err := luid.DeleteRoute(v4Split, netip.IPv4Unspecified()); err != nil {
		t.Fatalf("remove native IPv4 route for drift check: %v", err)
	}
	if err := luid.DeleteRoute(v6Split, netip.IPv6Unspecified()); err != nil {
		t.Fatalf("remove native IPv6 route for drift check: %v", err)
	}
	windowsWait(t, 25*time.Second, "native Wintun routes repaired", func() bool {
		_, v4Err := luid.Route(v4Split, netip.IPv4Unspecified())
		_, v6Err := luid.Route(v6Split, netip.IPv6Unspecified())
		return v4Err == nil && v6Err == nil && node.Status().NetworkError == ""
	})
	if active := windowsAdapterDNS(t, luid); !slices.Equal(active, []netip.Addr{dns.MagicDNSIPv4}) {
		t.Fatalf("Wintun DNS with exit active: %v, want [%s]", active, dns.MagicDNSIPv4)
	}
	if rules, err := windowsAckTierNRPT(ctx); err != nil || !strings.Contains(rules, dns.MagicDNSIPv4.String()) {
		t.Fatalf("NRPT did not apply MagicDNS: %q (%v)", rules, err)
	}

	for _, dst := range []netip.Addr{v4, v6} {
		t.Run(dst.String(), func(t *testing.T) {
			hc := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 4 * time.Second}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+netip.AddrPortFrom(dst, 80).String(), nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := hc.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil || string(body) != "exit" {
				t.Fatalf("HTTP through native Wintun: %q (%v)", body, err)
			}
		})
	}

	label := fmt.Sprintf("acktier-win-%x", time.Now().UnixNano())
	if msg, err := windowsMagicDNS(ctx, "direct-"+label+".test", nil); err != nil || msg.RCode != dnsmessage.RCodeSuccess || len(msg.Answers) != 1 {
		t.Fatalf("direct MagicDNS through Wintun: %s (%v)", msg.RCode, err)
	}
	checkWindowsBoundWintunDNS(t, ctx, iface.Index, "bound-"+label+".test")
	checkWindowsPhysicalDNSBlocked(t, ctx, physicalIfIndex, physicalDNS)
	checkWindowsPhysicalExitTCPBlocked(t, ctx, physicalIfIndex, v4)
	checkWindowsUnderlayBootstrapDNS(t, ctx, cfg.InterfaceName, physicalDNS)

	sandboxHostDNS := windowsSandboxForwardsDNSToHost()
	if sandboxHostDNS {
		t.Log("Windows Sandbox SendDnsToHost=1 detected (Dnscache forwards over hvsocket to host); skipping guest Dnscache assertions")
	} else {
		checkWindowsDefaultDNSOnline(t, ctx, label, v4)
	}

	if err := gateway.Close(); err != nil {
		t.Fatal(err)
	}
	windowsWait(t, 20*time.Second, "exit reports unreachable", func() bool {
		return node.Status().ExitNodeState == "unreachable"
	})
	checkWindowsSplitRoutes(t, iface.Index, true)
	if msg, err := windowsMagicDNS(ctx, "offline-"+label+".test", nil); err != nil || msg.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("unreachable exit direct MagicDNS: %s (%v), want SERVFAIL", msg.RCode, err)
	}
	checkWindowsPhysicalDNSBlocked(t, ctx, physicalIfIndex, physicalDNS)
	if !sandboxHostDNS {
		checkWindowsDefaultDNSOffline(t, ctx, label)
	}

	if err := node.SetExitNode("none"); err != nil {
		t.Fatalf("restore native Windows routing: %v", err)
	}
	checkWindowsSplitRoutes(t, iface.Index, false)
	requireNoAckTierNRPT(t, ctx)
	if after := windowsAdapterDNS(t, luid); !slices.Equal(after, dnsBefore) {
		t.Fatalf("Wintun DNS after exit disabled: %v, want %v", after, dnsBefore)
	}
}

func checkWindowsPhysicalExitTCPBlocked(t *testing.T, ctx context.Context, physicalIndex int, outbound netip.Addr) {
	t.Helper()
	if physicalIndex == 0 {
		t.Fatal("native WFP exit test requires a physical IPv4 interface")
	}
	const script = `
$socket = [Net.Sockets.Socket]::new([Net.Sockets.AddressFamily]::InterNetwork, [Net.Sockets.SocketType]::Stream, [Net.Sockets.ProtocolType]::Tcp)
try {
  $ifIndex = [Net.IPAddress]::HostToNetworkOrder([int]$env:ACKTIER_PHYS_IFINDEX)
  $socket.SetSocketOption([Net.Sockets.SocketOptionLevel]::IP, [Net.Sockets.SocketOptionName]31, [BitConverter]::GetBytes($ifIndex))
  try {
    $pending = $socket.BeginConnect([Net.IPAddress]::Parse($env:ACKTIER_EXIT_TEST_IP), 80, $null, $null)
    if (-not $pending.AsyncWaitHandle.WaitOne(2000)) { throw 'connection timed out without a WFP rejection' }
    $socket.EndConnect($pending)
    throw 'ordinary TCP connected over the physical interface'
  } catch {
    $cause = $_.Exception.GetBaseException()
    if ($cause -isnot [Net.Sockets.SocketException] -or $cause.SocketErrorCode -ne [Net.Sockets.SocketError]::AccessDenied) { throw }
    'BLOCKED_OK'
  }
} finally {
  $socket.Dispose()
}
`
	out, err := windowsPS(ctx, script, fmt.Sprintf("ACKTIER_PHYS_IFINDEX=%d", physicalIndex), "ACKTIER_EXIT_TEST_IP="+outbound.String())
	if err != nil || out != "BLOCKED_OK" {
		t.Fatalf("WFP did not explicitly reject physical TCP: %q (%v)", out, err)
	}
}

func checkWindowsDefaultDNSOnline(t *testing.T, ctx context.Context, label string, wantV4 netip.Addr) {
	t.Helper()
	appOut, err := windowsPS(ctx, fmt.Sprintf(`[Net.Dns]::GetHostAddresses('app-%s.example.com.') | ForEach-Object { $_.IPAddressToString }`, label))
	if err != nil || !slices.Contains(strings.Fields(appOut), wantV4.String()) {
		t.Fatalf("GetHostAddresses with exit online: %q (%v), want %s", appOut, err, wantV4)
	}
	cmdOut, err := windowsPS(ctx, fmt.Sprintf(`Resolve-DnsName -DnsOnly -NoHostsFile -Type A -Name 'cmdlet-%s.example.com.' | Where-Object IPAddress | Select-Object -ExpandProperty IPAddress`, label))
	if err != nil || !slices.Contains(strings.Fields(cmdOut), wantV4.String()) {
		t.Fatalf("Resolve-DnsName with exit online: %q (%v), want %s", cmdOut, err, wantV4)
	}
}

func checkWindowsDefaultDNSOffline(t *testing.T, ctx context.Context, label string) {
	t.Helper()
	if out, err := windowsPS(ctx, fmt.Sprintf(`[Net.Dns]::GetHostAddresses('offline-app-%s.example.com.') | ForEach-Object { $_.IPAddressToString }`, label)); err == nil {
		t.Fatalf("GetHostAddresses resolved %q while exit was unreachable; expected fail-closed SERVFAIL", out)
	}
	if out, err := windowsPS(ctx, fmt.Sprintf(`Resolve-DnsName -DnsOnly -NoHostsFile -Type A -Name 'offline-cmdlet-%s.example.com.'`, label)); err == nil {
		t.Fatalf("Resolve-DnsName resolved %q while exit was unreachable; expected fail-closed SERVFAIL", out)
	}
}

// checkWindowsPhysicalDNSBlocked verifies that non-AckTier processes cannot
// transmit DNS or DoT packets out the physical interface even when
// AllowLANAccess is enabled or a socket binds explicitly via IP_UNICAST_IF.
// Because Winsock UDP Send() buffers asynchronously in AFD.sys before WFP drops
// the datagram silently prior to NDIS, we verify:
//  1. TCP Connect on ports 53/853 fails;
//  2. UDP Send+Receive on ports 53/853 receives no response (even on LANs with transparent DNS);
//  3. pktmon at the NDIS NIC layer observes zero outbound Ethernet frames on ports 53/853.
func checkWindowsPhysicalDNSBlocked(t *testing.T, ctx context.Context, physicalIndex int, physicalDNS []netip.Addr) {
	t.Helper()
	if physicalIndex == 0 {
		t.Log("no physical IPv4 interface found; skipping WFP physical DNS block probe")
		return
	}
	targets := []string{dns.MagicDNSIPv4.String()}
	for _, s := range physicalDNS {
		if s.Is4() && s != dns.MagicDNSIPv4 {
			targets = append(targets, s.String())
			break
		}
	}
	workDir := filepath.Join(t.TempDir(), fmt.Sprintf("wfp-check-%d", time.Now().UnixNano()))
	if err := os.MkdirAll(workDir, 0700); err != nil {
		t.Fatal(err)
	}
	etlPath := filepath.Join(workDir, "pktmon.etl")
	txtPath := filepath.Join(workDir, "pktmon.txt")

	_ = exec.CommandContext(ctx, "pktmon.exe", "stop").Run()
	_ = exec.CommandContext(ctx, "pktmon.exe", "filter", "remove").Run()
	defer func() {
		_ = exec.CommandContext(context.Background(), "pktmon.exe", "stop").Run()
		_ = exec.CommandContext(context.Background(), "pktmon.exe", "filter", "remove").Run()
	}()
	for _, args := range [][]string{
		{"filter", "add", "Dns53", "-p", "53"},
		{"filter", "add", "Dns853", "-p", "853"},
		{"start", "--capture", "--comp", "nics", "--type", "flow", "--pkt-size", "0", "-f", etlPath},
	} {
		if out, err := exec.CommandContext(ctx, "pktmon.exe", args...).CombinedOutput(); err != nil {
			t.Fatalf("pktmon %v: %s (%v)", args, bytes.TrimSpace(out), err)
		}
	}
	time.Sleep(80 * time.Millisecond)

	const probeScript = `
Add-Type -TypeDefinition @"
using System;
using System.Net;
using System.Net.Sockets;
public static class PhysDnsProbe {
    private static void BindIf(Socket s, int ifIndex) {
        byte[] opt = BitConverter.GetBytes(IPAddress.HostToNetworkOrder(ifIndex));
        s.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)31, opt);
    }
    public static bool TryUdpExchange(int ifIndex, string targetIp, int port) {
        try {
            using (var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp)) {
                BindIf(s, ifIndex);
                s.ReceiveTimeout = 200;
                EndPoint ep = new IPEndPoint(IPAddress.Parse(targetIp), port);
                byte[] q = new byte[] { 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01, 0x00, 0x01 };
                s.SendTo(q, ep);
                byte[] buf = new byte[512];
                return s.ReceiveFrom(buf, ref ep) > 0;
            }
        } catch (SocketException) {
            return false;
        }
    }
    public static bool TryTcpConnect(int ifIndex, string targetIp, int port) {
        try {
            using (var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp)) {
                BindIf(s, ifIndex);
                var ar = s.BeginConnect(IPAddress.Parse(targetIp), port, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(250)) {
                    return false;
                }
                s.EndConnect(ar);
                return true;
            }
        } catch (SocketException) {
            return false;
        }
    }
}
"@

$ifIdx = [int]$env:ACKTIER_PHYS_IFINDEX
$targets = $env:ACKTIER_DNS_TARGETS -split ','
foreach ($dst in $targets) {
    foreach ($port in @(53, 853)) {
        if ([PhysDnsProbe]::TryUdpExchange($ifIdx, $dst, $port)) {
            throw "UDP probe to ${dst}:${port} received a response over physical interface $ifIdx"
        }
        if ([PhysDnsProbe]::TryTcpConnect($ifIdx, $dst, $port)) {
            throw "TCP probe to ${dst}:${port} connected over physical interface $ifIdx"
        }
    }
}
'BLOCKED_OK'
`
	out, err := windowsPS(ctx, probeScript,
		fmt.Sprintf("ACKTIER_PHYS_IFINDEX=%d", physicalIndex),
		"ACKTIER_DNS_TARGETS="+strings.Join(targets, ","),
	)
	time.Sleep(100 * time.Millisecond)
	if stopOut, stopErr := exec.CommandContext(ctx, "pktmon.exe", "stop").CombinedOutput(); stopErr != nil {
		t.Fatalf("pktmon stop: %s (%v)", bytes.TrimSpace(stopOut), stopErr)
	}
	_ = exec.CommandContext(ctx, "pktmon.exe", "filter", "remove").Run()
	if err != nil || !strings.Contains(out, "BLOCKED_OK") {
		t.Fatalf("WFP physical-interface DNS guard check failed: %q (%v)", out, err)
	}
	if convOut, convErr := exec.CommandContext(ctx, "pktmon.exe", "etl2txt", etlPath, "-o", txtPath, "--verbose").CombinedOutput(); convErr != nil {
		t.Fatalf("pktmon etl2txt: %s (%v)", bytes.TrimSpace(convOut), convErr)
	}
	if rawTxt, readErr := os.ReadFile(txtPath); readErr == nil {
		text := decodeWindowsText(rawTxt)
		ethTxRe := regexp.MustCompile(`PktGroupId\b.*\bTx\b.*\bEthernet\b`)
		for _, line := range strings.Split(text, "\n") {
			if ethTxRe.MatchString(line) {
				t.Fatalf("physical NIC transmitted blocked DNS frame: %s", strings.TrimSpace(line))
			}
		}
	} else if !errors.Is(readErr, os.ErrNotExist) {
		t.Fatalf("read pktmon text log: %v", readErr)
	}
}

func decodeWindowsText(raw []byte) string {
	if len(raw) >= 2 && raw[0] == 0xff && raw[1] == 0xfe {
		u16 := make([]uint16, (len(raw)-2)/2)
		for i := range u16 {
			u16[i] = binary.LittleEndian.Uint16(raw[2+i*2:])
		}
		return string(utf16.Decode(u16))
	}
	return string(raw)
}

func checkWindowsUnderlayBootstrapDNS(t *testing.T, ctx context.Context, tunnelName string, before []netip.Addr) {
	t.Helper()
	if len(before) == 0 {
		return
	}
	u := underlay.New(tunnelName)
	if _, err := u.Refresh(ctx); err != nil {
		t.Fatalf("underlay Refresh while exit active: %v", err)
	}
	if err := u.Activate(); err != nil {
		t.Fatalf("underlay Activate while exit active: %v", err)
	}
	defer func() { _ = u.Deactivate() }()
	snap := u.Snapshot()
	if snap == nil || len(snap.DNS) == 0 {
		t.Fatalf("underlay lost physical DNS servers while exit active: %+v", snap)
	}
	rctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	if _, err := u.ResolveUDP4(rctx, "example.com:443"); err != nil {
		t.Logf("underlay bootstrap ResolveUDP4 probe returned error (network may be offline): %v", err)
	}
}

func defaultPhysicalIPv4IfIndex(t *testing.T, tunnelName string) int {
	t.Helper()
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.Loopback || row.DestinationPrefix.PrefixLength != 0 {
			continue
		}
		iface, err := net.InterfaceByIndex(int(row.InterfaceIndex))
		if err == nil && !strings.EqualFold(iface.Name, tunnelName) && iface.Flags&net.FlagUp != 0 {
			return iface.Index
		}
	}
	return 0
}

func checkWindowsBoundWintunDNS(t *testing.T, ctx context.Context, index int, name string) {
	t.Helper()
	var indexBytes [4]byte
	binary.BigEndian.PutUint32(indexBytes[:], uint32(index))
	dialer := net.Dialer{
		Control: func(_, _ string, conn syscall.RawConn) error {
			const ipUnicastInterface = 31
			var sockErr error
			err := conn.Control(func(fd uintptr) {
				sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP,
					ipUnicastInterface, int(binary.NativeEndian.Uint32(indexBytes[:])))
			})
			return errors.Join(err, sockErr)
		},
	}
	msg, err := windowsMagicDNS(ctx, name, dialer.DialContext)
	if err != nil || msg.RCode != dnsmessage.RCodeSuccess || len(msg.Answers) != 1 {
		t.Fatalf("bound Wintun MagicDNS failed: rcode=%s answers=%d err=%v", msg.RCode, len(msg.Answers), err)
	}
}

type windowsDNSTraceDevice struct {
	tun.SystemDevice
	t *testing.T
}

func (d *windowsDNSTraceDevice) ReadPacket(buf []byte) (int, error) {
	n, err := d.SystemDevice.ReadPacket(buf)
	if err == nil {
		d.trace("from Windows", buf[:n])
	}
	return n, err
}

func (d *windowsDNSTraceDevice) WritePacket(raw []byte) error {
	err := d.SystemDevice.WritePacket(raw)
	if err == nil {
		d.trace("to Windows", raw)
	}
	return err
}

func (d *windowsDNSTraceDevice) trace(direction string, raw []byte) {
	pkt, err := pktutil.Parse(raw)
	if err != nil || (pkt.DstPort != 53 && pkt.SrcPort != 53) || pkt.Proto != pktutil.ProtoUDP {
		return
	}
	var msg dnsmessage.Message
	if msg.Unpack(pkt.Payload) != nil || len(msg.Questions) == 0 {
		return
	}
	q := msg.Questions[0]
	if strings.Contains(strings.ToLower(q.Name.String()), "-acktier-win-") {
		d.t.Logf("Wintun DNS %s: %s %s id=%d %s -> %s rcode=%s answers=%d",
			direction, q.Name, q.Type, msg.ID,
			netip.AddrPortFrom(pkt.SrcIP, pkt.SrcPort), netip.AddrPortFrom(pkt.DstIP, pkt.DstPort),
			msg.RCode, len(msg.Answers))
	}
}

func TestWindowsNativeNRPTCrashRecovery(t *testing.T) {
	requireWindowsSystemExitTest(t)
	const readyEnv = "ACKTIER_TEST_WINDOWS_NRPT_READY"
	if ready := os.Getenv(readyEnv); ready != "" {
		var owner dns.SystemDNS
		if err := owner.Enable(""); err != nil {
			t.Fatalf("create native NRPT default rule: %v", err)
		}
		if err := os.WriteFile(ready, nil, 0600); err != nil {
			t.Fatal(err)
		}
		time.Sleep(45 * time.Second)
		t.Fatal("parent did not stop the NRPT owner")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 42*time.Second)
	defer cancel()
	requireNoAckTierNRPT(t, ctx)

	var cleanup dns.SystemDNS
	t.Cleanup(func() {
		if err := cleanup.Disable(); err != nil {
			t.Errorf("cleanup system DNS: %v", err)
		}
		if t.Failed() {
			var recovery dns.SystemDNS
			if err := recovery.Disable(); err != nil {
				t.Errorf("retry cleanup of orphaned NRPT state: %v", err)
			}
		}
	})
	missing := fmt.Sprintf("acktier-missing-wintun-%d", os.Getpid())
	if err := cleanup.Enable(missing); !errors.Is(err, windows.ERROR_NOT_FOUND) {
		t.Fatalf("Enable with missing Wintun = %v, want adapter-not-found error", err)
	}
	requireNoAckTierNRPT(t, ctx)

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ready := filepath.Join(t.TempDir(), "nrpt-ready")
	seed := exec.CommandContext(ctx, exe, "-test.run=^TestWindowsNativeNRPTCrashRecovery$")
	seed.Env = append(seed.Environ(), readyEnv+"="+ready)
	var output bytes.Buffer
	seed.Stdout, seed.Stderr = &output, &output
	if err := seed.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if seed.ProcessState == nil {
			_ = seed.Process.Kill()
			_ = seed.Wait()
		}
		if t.Failed() && output.Len() != 0 {
			t.Logf("NRPT owner output:\n%s", &output)
		}
	}()
	windowsWait(t, 12*time.Second, "child owns the native NRPT policy", func() bool {
		_, err := os.Stat(ready)
		return err == nil
	})
	if err := cleanup.Disable(); err != nil {
		t.Fatalf("Disable while the other NRPT owner holds the lock: %v", err)
	}
	if mid, err := windowsAckTierNRPT(ctx); err != nil || !strings.Contains(mid, dns.MagicDNSIPv4.String()) {
		t.Fatalf("expected the active owner's NRPT rule to remain: %q (%v)", mid, err)
	}
	if err := seed.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = seed.Wait()
	if err := cleanup.Disable(); err != nil {
		t.Fatalf("retry Disable after the owner crashed: %v", err)
	}
	requireNoAckTierNRPT(t, ctx)
}

func windowsAdapterDNS(t *testing.T, luid winipcfg.LUID) []netip.Addr {
	t.Helper()
	servers, err := luid.DNS()
	if err != nil {
		t.Fatal(err)
	}
	for i := range servers {
		servers[i] = servers[i].Unmap()
	}
	slices.SortFunc(servers, netip.Addr.Compare)
	return servers
}

func windowsMagicDNS(ctx context.Context, name string, dial func(context.Context, string, string) (net.Conn, error)) (dnsmessage.Message, error) {
	var response dnsmessage.Message
	query := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 904, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
		}},
	}
	wire, err := query.Pack()
	if err != nil {
		return response, err
	}
	out, err := dns.Exchange(ctx, wire, []string{dns.MagicDNSIPv4.String()}, dial)
	if err != nil {
		return response, err
	}
	err = response.Unpack(out)
	return response, err
}

func checkWindowsSplitRoutes(t *testing.T, index int, present bool) {
	t.Helper()
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		t.Fatal(err)
	}
	found := make(map[netip.Prefix]bool)
	for _, row := range rows {
		if int(row.InterfaceIndex) == index {
			found[row.DestinationPrefix.Prefix()] = true
		}
	}
	for _, cidr := range []string{"0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"} {
		if got := found[netip.MustParsePrefix(cidr)]; got != present {
			t.Errorf("native Wintun route %s: present=%t, want %t", cidr, got, present)
		}
	}
}

func windowsWait(t *testing.T, timeout time.Duration, label string, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !ready() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out: %s", label)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
