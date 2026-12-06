package control_test

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/server/control"
	"github.com/ackwrap/acktier/internal/server/ipam"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestFirstRelayBindLoadsTenantWithoutRelockingQuota(t *testing.T) {
	ps, err := store.OpenPlatformStore(t.Context(), store.PlatformConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()
	rec, err := ps.CreateTenant(t.Context(), store.CreateTenantRequest{Slug: "relay-test", MaxNodes: 5})
	if err != nil {
		t.Fatal(err)
	}
	st, err := ps.Tenant(rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	key, err := st.CreatePreAuthKey("enroll", true, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pool := ipam.NewAllocator(ipam.DefaultIPv4Prefix, ipam.DefaultIPv6Prefix)
	req := types.RegisterRequest{MachineKey: types.PublicKey{1}, NodeKey: types.PublicKey{2}, AuthKey: key.Key}
	node, _, err := st.RegisterNode(req, "", pool.Allocate, pool.Release)
	if err != nil {
		t.Fatal(err)
	}
	s, err := control.NewMultiTenantServer(control.Config{}, ps)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if q := s.Relay().TenantQuota(rec.ID); q.MaxSessions != rec.MaxNodes {
		t.Fatalf("cold tenant session limit = %d, want %d", q.MaxSessions, rec.MaxNodes)
	}
	conn, relayConn := net.Pipe()
	defer conn.Close()
	go s.Relay().ServeConn(relayConn)
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	token := "ntok_" + rec.ID + "_" + strings.TrimPrefix(node.NodeToken, "ntok_")
	if err := protocol.WriteFrame(conn, protocol.EncodeRelayBind(req.NodeKey, token)); err != nil {
		t.Fatal(err)
	}
	frame, err := protocol.ReadFrame(conn)
	if err != nil {
		t.Fatal(err)
	}
	if ok, reason, err := protocol.DecodeRelayBindAck(frame); !ok || err != nil {
		t.Fatalf("first relay bind: reason=%q err=%v", reason, err)
	}
}
