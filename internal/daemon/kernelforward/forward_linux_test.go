//go:build linux

package kernelforward

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/pkg/types"
	"golang.org/x/sys/unix"
)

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
	if !f.HandlePacket(pktutil.BuildUDPPacket(src, dst, 30123, 4242, []byte("request"))) {
		t.Fatal("could not inject overlay UDP into forwarding TUN")
	}
	var natPort uint16
	for {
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
			if p.SrcIP != public || string(p.Payload) != "request" {
				t.Fatalf("unexpected outbound NAT packet: %+v", p)
			}
			natPort = p.SrcPort
			break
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
	if _, err := net.InterfaceByName(deviceName); err == nil || forward.dev != nil || forward.table || forward.rule[0] || forward.rule[1] {
		t.Fatal("sysctl restoration failure prevented TUN, firewall, or policy-rule cleanup")
	}
	forward.sysctls = nil
}
