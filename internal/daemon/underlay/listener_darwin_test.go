package underlay

import (
	"context"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func TestDarwinWildcardListenersKeepAllScopes(t *testing.T) {
	names := strings.Fields(os.Getenv("ACKTIER_TEST_DARWIN_UPLINKS"))
	if len(names) < 2 {
		t.Skip("requires two active macOS uplinks named in ACKTIER_TEST_DARWIN_UPLINKS")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	paths := New("test-acktier")
	if _, err := paths.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	udp, err := paths.ListenPacket(ctx, "udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	tcp, err := paths.Listen(ctx, "tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	if err := paths.Activate(); err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		interfaceInfo, err := net.InterfaceByName(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range []*darwinPort{udp.(*darwinPort), tcp.(*darwinPort)} {
			socket := p.sockets[interfaceInfo.Index]
			if socket == nil || p.sockets[0] != nil {
				t.Fatalf("no protected wildcard listener on %s at %s", name, p.address)
			}
		}
	}
	if err := paths.Deactivate(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []*darwinPort{udp.(*darwinPort), tcp.(*darwinPort)} {
		if len(p.sockets) != 1 || p.sockets[0] == nil {
			t.Fatalf("wildcard listener did not restore the unbound port %s", p.address)
		}
	}
	t.Logf("TCP and UDP shared their original ports across scopes %v and restored dual-stack wildcard listeners", names)
}
