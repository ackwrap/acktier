package rendezvous

import (
	"context"

	"github.com/ackwrap/acktier/pkg/types"
)

// BeaconKind identifies the signaling purpose of a rendezvous beacon.
type BeaconKind string

const (
	BeaconAnnounce     BeaconKind = "announce"
	BeaconPunch        BeaconKind = "punch"
	BeaconJoinRequest  BeaconKind = "join_req"
	BeaconJoinApproval BeaconKind = "join_ack"
)

// EndpointHint advertises a candidate transport endpoint for direct peer dialing.
type EndpointHint struct {
	Proto string `json:"p"`
	Addr  string `json:"a"`
	IPv6  bool   `json:"v6,omitempty"`
	LAN   bool   `json:"lan,omitempty"`
}

// LinkHint advertises a measured edge, never a membership grant.
type LinkHint struct {
	DatagramBudget types.DatagramBudget `json:"mtu,omitzero"`
	Target         types.PublicKey      `json:"k"`
	Proto          types.TransportProto `json:"p"`
	RTT            float64              `json:"ms"`
}

// Beacon is the plaintext signaling payload sealed inside an encrypted rendezvous frame.
type Beacon struct {
	Version       uint8          `json:"v"`
	Kind          BeaconKind     `json:"kind"`
	NetworkID     string         `json:"netId"`
	Source        string         `json:"src"`
	Target        string         `json:"dst,omitempty"`
	PolicyVersion uint64         `json:"policyVer,omitempty"`
	NATKind       string         `json:"natKind,omitempty"`
	PortStep      int16          `json:"portStep,omitempty"`
	CanRelay      bool           `json:"canRelay,omitempty"`
	SourceRoute   bool           `json:"sr,omitempty"`
	Links         []LinkHint     `json:"links,omitempty"`
	Endpoints     []EndpointHint `json:"eps,omitempty"`
	JoinCode      string         `json:"joinCode,omitempty"`
	Hostname      string         `json:"hostname,omitempty"`
	Timestamp     int64          `json:"ts"`
	Nonce         string         `json:"nonce"`
}

// Provider publishes and receives encrypted rendezvous beacons over an untrusted signaling plane.
type Provider interface {
	Start(ctx context.Context) error
	Publish(ctx context.Context, b Beacon) error
	Subscribe(handler func(Beacon))
	Close() error
}

// DefaultPublicBrokers is a diverse pool of public MQTT-over-WSS endpoints reachable globally and from China.
var DefaultPublicBrokers = []string{
	"wss://broker-cn.emqx.io:8084/mqtt",
	"wss://broker.emqx.io:8084/mqtt",
	"wss://test.mosquitto.org:8081/mqtt",
	"wss://broker.hivemq.com:8884/mqtt",
	"wss://mqtt.eclipseprojects.io:443/mqtt",
}
