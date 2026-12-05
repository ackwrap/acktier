//go:build linux || darwin || windows

package engine_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/server/control"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestPeerTransportsRecoverSessionAfterRestart(t *testing.T) {
	protocols := types.PeerTransports()
	for _, proto := range append(protocols[:], "") {
		name, via := string(proto), "direct-"+string(proto)
		withRelay := proto == ""
		if withRelay {
			name, via = "center-relay", "relay"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			members := []owner.Member{
				{ID: 1, Name: "sender", IPv4: netip.MustParseAddr("100.64.0.11"), IPv6: netip.MustParseAddr("fd7a:115c:a1e0::11")},
				{ID: 2, Name: "receiver", IPv4: netip.MustParseAddr("100.64.0.12"), IPv6: netip.MustParseAddr("fd7a:115c:a1e0::12")},
			}
			for i := range members {
				saved, err := state.LoadOrCreate(filepath.Join(dir, members[i].Name+".json"))
				if err != nil {
					t.Fatal(err)
				}
				members[i].NodeKey = saved.Get().NodeKey.Public()
			}
			url, key, trustPath := startPeerRestartControl(t, dir, members)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			start := func(member owner.Member, authKey string) (*client.Node, *tun.MemoryDevice) {
				t.Helper()
				device := tun.NewMemoryDevice(member.Name, tun.DefaultMTU)
				cfg := client.NodeConfig{
					StatePath: filepath.Join(dir, member.Name+".json"), TUNMode: client.TUNCustom, CustomTUN: device,
					RequireOwner: true, OwnerTrustFile: trustPath, DisableUDP: !proto.UsesUDP(),
				}
				if !withRelay {
					cfg.RelayDial = func(context.Context, string, string) (net.Conn, error) {
						return nil, errors.New("center relay disabled for direct transport test")
					}
				}
				const listen = "127.0.0.1:0"
				switch proto {
				case types.ProtoUDP:
					cfg.UDPListenAddr = listen
				case types.ProtoTCP:
					cfg.TCPListenAddr = listen
				case types.ProtoHY2:
					cfg.HY2ListenAddr = listen
				case types.ProtoAnyTLS:
					cfg.AnyTLSListenAddr = listen
				}
				node, err := client.NewNode(cfg)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = node.Close() })
				nm, err := node.Up(ctx, client.UpOptions{
					ServerURL: url, AuthKey: authKey, Hostname: member.Name, RelayMode: types.RelayModeOff,
				})
				if err != nil {
					t.Fatal(err)
				}
				self := nm.Self
				if self.NodeKey != member.NodeKey || self.IPv4 != member.IPv4 || self.IPv6 != member.IPv6 {
					t.Fatalf("%s did not retain its signed identity and addresses: %+v", member.Name, self)
				}
				return node, device
			}

			sender, receiver := members[0], members[1]
			a, ta := start(sender, key)
			b, tb := start(receiver, key)
			if withRelay {
				awaitWarmCenterRelay(t, ctx, a, b)
				checkDirectOnlyWithoutDirectPath(t, ctx, a, receiver.Name)
			}
			awaitPeerPath(t, ctx, a, receiver.Name, via)
			first := pktutil.BuildUDPPacket(sender.IPv4, receiver.IPv4, 34000, 38200, []byte("before restart"))
			checkPeerCarrierPacket(t, ctx, ta, tb, first)

			if err := b.Close(); err != nil {
				t.Fatal(err)
			}
			restarted, newTUN := start(receiver, "") // Reuse the saved identity and credential.
			path := awaitPeerPath(t, ctx, a, receiver.Name, via)
			if a.Status().RelayConnected != withRelay || restarted.Status().RelayConnected != withRelay {
				t.Fatalf("unexpected center relay state (want connected=%t)", withRelay)
			}

			// Only the original sender offers traffic. Retransmit the SYN
			// if the first one arrived before the session was re-established.
			syn := pktutil.BuildTCPPacket(sender.IPv6, receiver.IPv6, 34001, 38200, 1, 0, pktutil.TCPFlagSYN, 4096, nil)
			recoverCtx, stop := context.WithTimeout(ctx, 3*time.Second)
			defer stop()
			if err := retryPeerCarrierPacket(recoverCtx, ta, newTUN, syn); err != nil {
				t.Fatalf("peer path %s (%s) reachable, but application data did not recover: %v; sender: %+v; receiver: %+v",
					path.Via, path.Endpoint, err, a.Status().Peers, restarted.Status().Peers)
			}
			udp := pktutil.BuildUDPPacket(sender.IPv4, receiver.IPv4, 34000, 38200, []byte("after restart"))
			if err := ta.InjectOutbound(udp); err != nil {
				t.Fatal(err)
			}
			// A retransmitted SYN might still be in flight.
			for {
				select {
				case got := <-newTUN.ReceiveInbound():
					if bytes.Equal(got, udp) {
						return
					}
					if !bytes.Equal(got, syn) {
						t.Fatal("unexpected post-restart UDP packet")
					}
				case <-recoverCtx.Done():
					t.Fatal("TCP recovered, but UDP did not")
				}
			}
		})
	}
}

func checkDirectOnlyWithoutDirectPath(t *testing.T, ctx context.Context, node *client.Node, peer string) {
	t.Helper()
	if err := node.SetPeerTransport(peer, "direct"); err != nil {
		t.Fatal(err)
	}
	peers := node.Status().Peers
	if len(peers) != 1 || peers[0].PeerTransport != "direct" || peers[0].ActivePath != "unavailable-direct" {
		t.Fatalf("direct-only link should report an unavailable path: %+v", peers)
	}
	pingCtx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	if result, err := node.Ping(pingCtx, peer); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("direct-only ping reached a peer without a direct path: %+v, %v", result, err)
	}
	if err := node.SetPeerTransport(peer, "auto"); err != nil {
		t.Fatal(err)
	}
}

// No diagnostic probe or application packet should be required for the
// center-relay-only pair to report an active path in both directions.
func awaitWarmCenterRelay(t *testing.T, ctx context.Context, nodes ...*client.Node) {
	t.Helper()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		ready := 0
		for _, node := range nodes {
			for _, peer := range node.Status().Peers {
				if peer.ActivePath != "relay" {
					continue
				}
				if peer.TxBytes != 0 || peer.RxBytes != 0 {
					t.Fatalf("unexpected application traffic during prewarm: %+v", peer)
				}
				ready++
			}
		}
		if ready == len(nodes) {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("center-relay session did not establish without application traffic")
		case <-ticker.C:
		}
	}
}

func startPeerRestartControl(t *testing.T, dir string, members []owner.Member) (url, authKey, trustPath string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust := owner.NewTrust(pub, 1)
	trustPath = filepath.Join(dir, "trust.json")
	raw, err := json.Marshal(trust)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(trustPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := store.NewFileStore("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.ConfigureOwner(trust); err != nil {
		t.Fatal(err)
	}
	snap := owner.Snapshot{
		Version: 1, ExpiresAt: time.Now().Add(time.Hour), Members: members,
		PacketFilter: []types.FilterRule{{
			Action: types.FilterAccept, SrcPrefixes: members[0].Peer().AllowedIPs, DstPrefixes: members[1].Peer().AllowedIPs,
			DstPortStart: 38200, DstPortEnd: 38200,
		}},
	}
	env, err := owner.Sign(snap, priv, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.PublishOwner(env, time.Now()); err != nil {
		t.Fatal(err)
	}
	key, err := db.CreatePreAuthKey("restart test", true, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(control.NewServer(control.Config{RequireOwner: true}, db).Handler())
	t.Cleanup(server.Close)
	return server.URL, key.Key, trustPath
}
