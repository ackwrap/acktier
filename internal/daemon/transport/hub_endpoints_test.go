package transport

import (
	"context"
	"slices"
	"testing"

	"github.com/ackwrap/acktier/pkg/types"
)

type stubEndpointDriver struct {
	proto types.TransportProto
	addr  string
}

func (d stubEndpointDriver) Proto() types.TransportProto                 { return d.proto }
func (d stubEndpointDriver) LocalAddr() string                           { return d.addr }
func (d stubEndpointDriver) Send(context.Context, string, []byte) error  { return nil }
func (d stubEndpointDriver) Close() error                                { return nil }

func TestLocalEndpointsOrderIsDeterministic(t *testing.T) {
	h := NewHub()
	h.Register(stubEndpointDriver{proto: types.ProtoAnyTLS, addr: "0.0.0.0:15665"})
	h.Register(stubEndpointDriver{proto: types.ProtoTCP, addr: "0.0.0.0:15664"})
	h.Register(stubEndpointDriver{proto: types.ProtoHY2, addr: "0.0.0.0:15665"})
	h.Register(stubEndpointDriver{proto: types.ProtoUDP, addr: "0.0.0.0:15664"})

	extra := []types.Endpoint{
		{Proto: types.ProtoUDP, Addr: "203.0.113.10:15664"},
	}
	baseline := h.LocalEndpoints("", extra)
	if len(baseline) == 0 {
		t.Fatal("expected at least one local endpoint")
	}

	for i := 0; i < 50; i++ {
		got := h.LocalEndpoints("", extra)
		if !slices.Equal(baseline, got) {
			t.Fatalf("iteration %d: endpoint order drifted:\nbaseline=%+v\ngot=%+v", i, baseline, got)
		}
	}
}

func TestLocalEndpointsExplicitBindOrderIsDeterministic(t *testing.T) {
	h := NewHub()
	h.Register(stubEndpointDriver{proto: types.ProtoAnyTLS, addr: "198.51.100.1:15665"})
	h.Register(stubEndpointDriver{proto: types.ProtoHY2, addr: "198.51.100.1:15665"})
	h.Register(stubEndpointDriver{proto: types.ProtoTCP, addr: "198.51.100.1:15664"})
	h.Register(stubEndpointDriver{proto: types.ProtoUDP, addr: "198.51.100.1:15664"})

	want := []types.Endpoint{
		{Proto: types.ProtoUDP, Addr: "198.51.100.1:15664"},
		{Proto: types.ProtoHY2, Addr: "198.51.100.1:15665"},
		{Proto: types.ProtoTCP, Addr: "198.51.100.1:15664"},
		{Proto: types.ProtoAnyTLS, Addr: "198.51.100.1:15665"},
	}
	for i := 0; i < 50; i++ {
		got := h.LocalEndpoints("", nil)
		if !slices.Equal(want, got) {
			t.Fatalf("iteration %d: got %+v, want %+v", i, got, want)
		}
	}
}
