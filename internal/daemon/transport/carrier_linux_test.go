//go:build linux

package transport_test

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestLinuxPeerCarriersUnderExitCapture(t *testing.T) {
	if os.Getenv("ACKTIER_TEST_LINUX_NETNS") != "1" {
		t.Skip("requires isolated network and mount namespaces")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	ip := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, "ip", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("ip %v: %s (%v)", args, out, err)
		}
		return string(out)
	}

	const ns = "acktier-carrier-peer"
	const uplink = "carrier-uplink"
	const v4 = "203.0.113.19"
	const v6 = "2001:db8:2::19"
	ip("link", "set", "lo", "up")
	ip("netns", "add", ns)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns).Run() })
	ip("link", "add", uplink, "type", "veth", "peer", "name", "carrier-peer", "netns", ns)
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", uplink).Run() })
	ip("link", "set", uplink, "up")
	ip("addr", "add", "192.0.2.2/24", "dev", uplink)
	ip("-6", "addr", "add", "2001:db8:1::2/64", "dev", uplink, "nodad")
	ip("-n", ns, "link", "set", "lo", "up")
	ip("-n", ns, "link", "set", "carrier-peer", "up")
	ip("-n", ns, "addr", "add", "192.0.2.1/24", "dev", "carrier-peer")
	ip("-n", ns, "-6", "addr", "add", "2001:db8:1::1/64", "dev", "carrier-peer", "nodad")
	ip("-n", ns, "addr", "add", v4+"/32", "dev", "lo")
	ip("-n", ns, "-6", "addr", "add", v6+"/128", "dev", "lo", "nodad")
	ip("route", "add", "default", "via", "192.0.2.1", "dev", uplink)
	ip("-6", "route", "add", "default", "via", "2001:db8:1::1", "dev", uplink)

	dev, err := tun.CreateOSDevice("carrier-tun", tun.DefaultMTU)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	system := dev.(tun.SystemDevice)
	if err := system.ConfigureAddresses(netip.MustParsePrefix("100.64.0.9/10"), netip.MustParsePrefix("fd7a:115c:a1e0::9/64")); err != nil {
		t.Fatal(err)
	}
	physical := underlay.New(dev.Name())
	if _, err := physical.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if err := physical.Activate(); err != nil {
		t.Fatal(err)
	}
	if err := system.SyncNetwork(tun.RoutePlan{Exit: true}); err != nil {
		t.Fatal(err)
	}

	for _, proto := range []types.TransportProto{types.ProtoHY2, types.ProtoAnyTLS} {
		for _, host := range []string{v4, v6} {
			t.Run(string(proto)+"/"+host, func(t *testing.T) {
				if route := ip("route", "get", host); !strings.Contains(route, " dev "+dev.Name()+" ") {
					t.Fatalf("ordinary traffic is not captured: %s", route)
				}
				echo := startLinuxCarrierFixture(t, ctx, ns, proto, host)
				rx := make(chan string, 2)
				onRecv := func(pkt []byte, _ types.Endpoint) { rx <- string(pkt) }
				var driver interface {
					transport.Driver
					ResetConnections()
				}
				var err error
				if proto == types.ProtoHY2 {
					driver, err = transport.NewHY2Driver(nil, physical.DialContext, onRecv)
				} else {
					driver, err = transport.NewAnyTLSDriver(nil, physical.DialContext, onRecv)
				}
				if err != nil {
					t.Fatal(err)
				}
				defer driver.Close()
				for _, payload := range []string{"before reconnect", "after reconnect"} {
					if err := driver.Send(ctx, echo, []byte(payload)); err != nil {
						t.Fatalf("physical dial/send: %v", err)
					}
					select {
					case got := <-rx:
						if got != payload {
							t.Fatalf("got %q, want %q", got, payload)
						}
					case <-ctx.Done():
						t.Fatal("no reply over physical network")
					}
					driver.ResetConnections()
				}
			})
		}
	}
}

func startLinuxCarrierFixture(t *testing.T, ctx context.Context, ns string, proto types.TransportProto, host string) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "ip", "netns", "exec", ns, exe, "-test.run=^TestLinuxPeerCarrierFixture$")
	cmd.Env = append(cmd.Environ(), "ACKTIER_TEST_PEER_CARRIER="+string(proto), "ACKTIER_TEST_PEER_HOST="+host)
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	endpoint := strings.TrimSpace(line)
	if _, addrErr := netip.ParseAddrPort(endpoint); err != nil || addrErr != nil {
		t.Fatalf("carrier fixture did not report a listening address: %q (%v, %v)", line, err, addrErr)
	}
	return endpoint
}

func TestLinuxPeerCarrierFixture(t *testing.T) {
	proto := types.TransportProto(os.Getenv("ACKTIER_TEST_PEER_CARRIER"))
	host := os.Getenv("ACKTIER_TEST_PEER_HOST")
	if !proto.Valid() || host == "" || os.Getenv("ACKTIER_TEST_LINUX_NETNS") != "1" {
		t.Skip("fixture subprocess")
	}
	addr := net.JoinHostPort(host, "0")
	hub := transport.NewHub()
	defer hub.Close()
	onRecv := func(pkt []byte, src types.Endpoint) {
		if err := hub.Send(t.Context(), src, pkt); err != nil {
			t.Errorf("echo: %v", err)
		}
	}
	var driver transport.Driver
	var err error
	if proto == types.ProtoHY2 {
		socket, listenErr := net.ListenPacket("udp", addr)
		if listenErr != nil {
			t.Fatal(listenErr)
		}
		driver, err = transport.NewHY2Driver(socket, nil, onRecv)
	} else {
		listener, listenErr := net.Listen("tcp", addr)
		if listenErr != nil {
			t.Fatal(listenErr)
		}
		driver, err = transport.NewAnyTLSDriver(listener, nil, onRecv)
	}
	if err != nil {
		t.Fatal(err)
	}
	hub.Register(driver)
	fmt.Println(driver.LocalAddr())
	select {}
}
