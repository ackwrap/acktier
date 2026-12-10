//go:build linux

package kernelforward

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/types"
	"golang.org/x/sys/unix"
)

func TestLinuxKernelGatewayIPv4OnlyDevice(t *testing.T) {
	if os.Getenv("ACKTIER_TEST_LINUX_NETNS") != "1" {
		t.Skip("requires an isolated Linux network namespace")
	}
	const path = "/proc/sys/net/ipv6/conf/default/disable_ipv6"
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("1\n"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.WriteFile(path, original, 0); err != nil {
			t.Error(err)
		}
	})
	gw, err := New(1280, func([]byte) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := gw.Sync(nil, nil, netip.Addr{}, types.Overlay{}); err != nil {
			t.Error(err)
		}
	})
	if err := gw.Sync([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, nil, netip.Addr{}, types.Overlay{}); err != nil {
		t.Fatal(err)
	}
	f := gw.(*forwarder)
	if !f.Active() || !f.rule[0] || f.routeCount[0] == 0 || f.rule[1] || f.routeCount[1] != 0 {
		t.Fatalf("IPv4-only gateway: active=%t, rules=%v, routes=%v", f.Active(), f.rule, f.routeCount)
	}
}

func TestLinuxKernelGatewayNATAndRevocation(t *testing.T) {
	if os.Getenv("ACKTIER_TEST_LINUX_NETNS") != "1" {
		t.Skip("requires an isolated Linux network namespace")
	}
	run := func(args ...string) {
		t.Helper()
		if err := command("", "ip", args...); err != nil {
			t.Fatal(err)
		}
	}
	run("link", "add", "test-uplink", "type", "veth", "peer", "name", "test-remote")
	t.Cleanup(func() { _ = command("", "ip", "link", "del", "test-uplink") })
	run("link", "set", "lo", "up")
	run("link", "set", "test-uplink", "up")
	run("link", "set", "test-remote", "up")
	run("addr", "add", "10.77.76.2/24", "dev", "test-uplink")
	run("route", "add", "default", "dev", "test-uplink")

	uplink, err := net.InterfaceByName("test-uplink")
	if err != nil {
		t.Fatal(err)
	}
	remote, err := net.InterfaceByName("test-remote")
	if err != nil {
		t.Fatal(err)
	}
	run("neigh", "replace", "10.77.76.9", "lladdr", remote.HardwareAddr.String(), "nud", "permanent", "dev", uplink.Name)

	var linkType [2]byte
	binary.BigEndian.PutUint16(linkType[:], unix.ETH_P_IP)
	protocol := binary.NativeEndian.Uint16(linkType[:])
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(protocol))
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: protocol, Ifindex: remote.Index}); err != nil {
		t.Fatal(err)
	}
	deadline := unix.NsecToTimeval(int64(2 * time.Second))
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &deadline); err != nil {
		t.Fatal(err)
	}

	overlay := types.Overlay{
		IPv4Pool:       types.DefaultPrivateIPv4Pool,
		IPv6Pool:       netip.MustParsePrefix("fd4a:9d2e:7c81:77::/64"),
		IPv4LastSubnet: types.DefaultPrivateIPv4LastSubnet,
	}
	src, dst := netip.MustParseAddr("10.77.253.9"), netip.MustParseAddr("10.77.76.9")
	replies := make(chan []byte, 4)
	f, err := New(1280, func(raw []byte) {
		if p, err := pktutil.Parse(raw); err != nil || p.DstIP != src {
			return
		}
		select {
		case replies <- append([]byte(nil), raw...):
		default:
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.Sync(nil, nil, netip.Addr{}, types.Overlay{}); err != nil {
			t.Error(err)
		}
	})
	public := netip.MustParseAddr("10.77.76.2")
	routes := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	// Leave the return rule and firewall from an earlier instance in place.
	run(append([]string{"-4", "rule", "add"}, returnRule()...)...)
	legacy := firewall(routes, nil, netip.Addr{}, types.Overlay{}, true, true)
	legacy = strings.Replace(legacy, " comment \"AckTier kernel exit forwarding\";\n", "", 1)
	if err := command(legacy, "nft", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	rules := []types.FilterRule{{
		Action: types.FilterAccept, IPProto: pktutil.ProtoUDP,
		SrcPrefixes: []netip.Prefix{netip.PrefixFrom(src, 32)}, DstPrefixes: []netip.Prefix{netip.PrefixFrom(dst, 32)},
		DstPortStart: 4242, DstPortEnd: 4242,
	}}
	if err := f.Sync(routes, rules, netip.Addr{}, overlay); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("ACKTIER_TEST_NFT_TRACE") == "1" {
		ctx, cancel := context.WithCancel(context.Background())
		trace := exec.CommandContext(ctx, "nft", "monitor", "trace")
		trace.Stdout, trace.Stderr = os.Stderr, os.Stderr
		if err := trace.Start(); err != nil {
			cancel()
			t.Fatal(err)
		}
		defer func() { cancel(); _ = trace.Wait() }()
		if err := command("", "nft", "insert", "rule", "inet", tableName, "classify", "meta", "nftrace", "set", "1"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	const offset = 20
	requests := []string{"first", "second"}
	var packets [][]byte
	for _, request := range requests {
		pkt := pktutil.BuildUDPPacket(src, dst, 30123, 4242, []byte(request))
		packets = append(packets, append(make([]byte, offset), pkt...))
	}
	f.HandlePacketBatch(packets, offset)
	var natPort uint16
	for received := 0; received < len(requests); {
		var buf [2048]byte
		n, _, err := unix.Recvfrom(fd, buf[:], 0)
		if err != nil {
			for _, args := range [][]string{{"ip", "-s", "link", "show", "dev", deviceName},
				{"ip", "-s", "link", "show", "dev", uplink.Name},
				{"ip", "route", "get", dst.String(), "from", src.String(), "iif", deviceName, "mark", "0xc0000"},
				{"sysctl", "net.ipv4.ip_forward", "net.ipv4.conf.all.rp_filter"}} {
				out, _ := exec.Command(args[0], args[1:]...).CombinedOutput()
				t.Logf("%v: %s", args, out)
			}
			t.Fatalf("NAT datagram did not reach uplink: %v", err)
		}
		p, err := pktutil.Parse(buf[:n])
		if err == nil && p.DstIP == dst && p.DstPort == 4242 {
			if p.SrcIP != public || string(p.Payload) != requests[received] {
				t.Fatalf("unexpected outbound NAT packet: %+v", p)
			}
			natPort = p.SrcPort
			received++
		}
	}
	reply := pktutil.BuildUDPPacket(dst, public, 4242, natPort, []byte("response"))
	link := unix.SockaddrLinklayer{Protocol: protocol, Ifindex: remote.Index, Halen: 6}
	copy(link.Addr[:], uplink.HardwareAddr)
	if err := unix.Sendto(fd, reply, 0, &link); err != nil {
		t.Fatal(err)
	}
	select {
	case raw := <-replies:
		p, err := pktutil.Parse(raw)
		if err != nil || p.DstIP != src || p.DstPort != 30123 || string(p.Payload) != "response" {
			t.Fatalf("unexpected NAT return packet: %+v, %v", p, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("reverse NAT did not reach forwarding TUN")
	}
	if err := f.Sync(routes, []types.FilterRule{{Action: types.FilterDrop}}, netip.Addr{}, overlay); err != nil {
		t.Fatal(err)
	}
	if err := unix.Sendto(fd, reply, 0, &link); err != nil {
		t.Fatal(err)
	}
	select {
	case <-replies:
		t.Fatal("revoked flow still receives return traffic")
	case <-time.After(200 * time.Millisecond):
	}
	forward := f.(*forwarder)
	forward.sysctls = append(forward.sysctls, sysctlChange{Path: t.TempDir(), Before: "0", After: "1"})
	if err := f.Sync(nil, nil, netip.Addr{}, types.Overlay{}); err == nil {
		t.Fatal("expected the simulated sysctl restoration error")
	}
	// TUN must be closed and injection stopped, while the nftables isolation table
	// MUST remain intact until forwarding sysctl restoration is confirmed.
	if _, err := net.InterfaceByName(deviceName); err == nil || forward.dev != nil || forward.active || !forward.table {
		t.Fatalf("expected TUN closed and firewall table retained on sysctl failure: dev=%v active=%v table=%v", forward.dev, forward.active, forward.table)
	}
	forward.sysctls = nil
	if err := f.Sync(nil, nil, netip.Addr{}, types.Overlay{}); err != nil {
		t.Fatalf("final cleanup after clearing failed sysctl failed: %v", err)
	}
	if forward.table || forward.rule[0] || forward.rule[1] {
		t.Fatalf("expected full cleanup once sysctl restoration succeeds: table=%v rules=%v", forward.table, forward.rule)
	}
}

func TestKernelForwarderTableDriftSysctlFailureAndAutoFallback(t *testing.T) {
	overlay := types.Overlay{
		IPv4Pool:       types.DefaultPrivateIPv4Pool,
		IPv6Pool:       netip.MustParsePrefix("fd4a:9d2e:7c81:77::/64"),
		IPv4LastSubnet: types.DefaultPrivateIPv4LastSubnet,
	}
	routes := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}

	tableAlive := true
	tableApplies := 0
	tableDeletes := 0
	const inputDrop = `{"rule":{"chain":"input","expr":[{"drop":null}]}}`
	const inputAccept = `{"rule":{"chain":"input","expr":[{"accept":null}]}}`
	// This fixture has the expected number of rules. Keep its structure intact
	// while editing the input verdict to exercise the live digest comparison.
	table := `{"nftables":[{"table":{"family":"inet","name":"` + tableName + `","comment":"` + tableOwner + `"}},` +
		strings.Repeat(`{"rule":{"chain":"forward","expr":[{"drop":null}]}},`, 19) + inputDrop + `]}`
	liveTable := table
	var nftApplyErr error
	sysctls := map[string]string{
		"/proc/sys/net/ipv4/ip_forward":          "1",
		"/proc/sys/net/ipv6/conf/all/forwarding": "1",
	}
	var sysctlWriteErr error

	f := &forwarder{
		nft:        "nft",
		auto:       true,
		dev:        tun.NewMemoryDevice(deviceName, 1280),
		active:     true,
		table:      true,
		forwarding: true,
		overlay:    overlay,
		v4WasOff:   true,
		v6WasOff:   true,
		sysctls: []sysctlChange{
			{Path: "/proc/sys/net/ipv4/ip_forward", Before: "0", After: "1"},
		},
		tableOutputFn: func() (string, error) {
			if !tableAlive {
				return "", errors.New("table missing")
			}
			return liveTable, nil
		},
		ownedTableFn: func() (bool, error) { return tableAlive, nil },
		runCmdFn: func(input, program string, args ...string) error {
			if program == "nft" && len(args) >= 1 && args[0] == "-f" {
				tableApplies++
				if nftApplyErr != nil {
					return nftApplyErr
				}
				tableAlive = true
				liveTable = table
				return nil
			}
			if program == "nft" && len(args) >= 1 && args[0] == "delete" {
				tableDeletes++
				tableAlive = false
				return nil
			}
			return nil
		},
		readSysctlFn: func(path string) ([]byte, error) {
			return []byte(sysctls[path] + "\n"), nil
		},
		writeSysctlFn: func(path string, data []byte) error {
			if sysctlWriteErr != nil {
				return sysctlWriteErr
			}
			sysctls[path] = strings.TrimSpace(string(data))
			return nil
		},
	}
	f.program = firewall(routes, nil, netip.Addr{}, overlay, true, true)
	digest, err := f.readTableDigest(f.program)
	if err != nil {
		t.Fatal(err)
	}
	f.tableDigest = digest

	// 1. Steady state: table intact -> no rebuild.
	if err := f.Sync(routes, nil, netip.Addr{}, overlay); err != nil {
		t.Fatalf("steady Sync failed: %v", err)
	}
	if !f.Active() || tableApplies != 0 {
		t.Fatalf("expected steady active with 0 applies, active=%v applies=%d", f.Active(), tableApplies)
	}

	liveTable = strings.Replace(table, inputDrop, inputAccept, 1)
	if err := f.Sync(routes, nil, netip.Addr{}, overlay); err != nil || !f.Active() || tableApplies != 1 || liveTable != table {
		t.Fatalf("in-place verdict drift not repaired: err=%v active=%v applies=%d", err, f.Active(), tableApplies)
	}

	// Table wiped by firewall reload -> Sync detects drift and atomically rebuilds.
	tableAlive = false
	if err := f.Sync(routes, nil, netip.Addr{}, overlay); err != nil {
		t.Fatalf("Sync rebuild after table drift failed: %v", err)
	}
	if !f.Active() || !tableAlive || tableApplies != 2 {
		t.Fatalf("expected table rebuilt and active restored, active=%v alive=%v applies=%d", f.Active(), tableAlive, tableApplies)
	}

	// 3. stop() when sysctl restore fails -> MUST retain protection table and pause injection!
	sysctlWriteErr = errors.New("read-only /proc/sys")
	if err := f.Sync(nil, nil, netip.Addr{}, overlay); err == nil {
		t.Fatal("expected error when sysctl restoration fails during stop")
	}
	if f.Active() || !f.table || tableDeletes != 0 {
		t.Fatalf("protection table MUST stay intact when sysctl restore fails: active=%v table=%v deletes=%d", f.Active(), f.table, tableDeletes)
	}

	// 4. Normal close once sysctl succeeds -> restores sysctl FIRST, then deletes protection table.
	sysctlWriteErr = nil
	if err := f.Sync(nil, nil, netip.Addr{}, overlay); err != nil {
		t.Fatalf("clean stop failed: %v", err)
	}
	if f.Active() || f.table || tableDeletes != 1 || sysctls["/proc/sys/net/ipv4/ip_forward"] != "0" {
		t.Fatalf("expected clean stop: active=%v table=%v deletes=%d ip_forward=%q",
			f.Active(), f.table, tableDeletes, sysctls["/proc/sys/net/ipv4/ip_forward"])
	}

	// 5. Auto-mode userspace fallback when table rebuild fails (and sysctl restores cleanly).
	f.dev = tun.NewMemoryDevice(deviceName, 1280)
	f.active = true
	f.table = true
	f.forwarding = true
	f.sysctls = []sysctlChange{{Path: "/proc/sys/net/ipv4/ip_forward", Before: "0", After: "1"}}
	sysctls["/proc/sys/net/ipv4/ip_forward"] = "1"
	tableAlive = false
	nftApplyErr = errors.New("nft unavailable")
	if err := f.Sync(routes, nil, netip.Addr{}, overlay); err != nil {
		t.Fatalf("auto mode should fall back to userspace cleanly when stop succeeds, got %v", err)
	}
	if f.Active() || f.table || sysctls["/proc/sys/net/ipv4/ip_forward"] != "0" {
		t.Fatalf("expected auto fallback to userspace with restored sysctl: active=%v table=%v ip_forward=%q",
			f.Active(), f.table, sysctls["/proc/sys/net/ipv4/ip_forward"])
	}
}
