package types

import (
	"net/netip"
	"time"
)

// NodeID uniquely identifies a registered node in the control plane.
type NodeID uint64

// TransportProto identifies the underlying transport protocol of an endpoint.
type TransportProto string

const (
	ProtoUDP    TransportProto = "udp"
	ProtoTCP    TransportProto = "tcp"
	ProtoHY2    TransportProto = "hy2"
	ProtoAnyTLS TransportProto = "anytls"
)

// PeerTransports returns the supported direct transports.
func PeerTransports() [4]TransportProto {
	return [...]TransportProto{ProtoUDP, ProtoHY2, ProtoTCP, ProtoAnyTLS}
}

// Valid reports whether p is a supported peer transport.
func (p TransportProto) Valid() bool {
	return p == ProtoUDP || p == ProtoTCP || p == ProtoHY2 || p == ProtoAnyTLS
}

// UsesUDP reports whether p needs UDP sockets between peers.
func (p TransportProto) UsesUDP() bool {
	return p == ProtoUDP || p == ProtoHY2
}

// TransportPorts maps an enabled peer transport to its local listening port (1-65535).
type TransportPorts map[TransportProto]uint16

// Endpoint describes a reachable network address and transport protocol for a peer.
type Endpoint struct {
	Proto TransportProto `json:"proto"`
	Addr  string         `json:"addr"` // host:port or ip:port
	IsLAN bool           `json:"isLan,omitempty"`
}

// RelayMode controls whether a node acts as a peer-to-peer ciphertext relay (stepping-stone) for other nodes.
type RelayMode string

const (
	RelayModeAuto RelayMode = "auto" // Default: auto-enable CanRelay when public IP / open-public STUN / UPnP is detected
	RelayModeOn   RelayMode = "on"   // Force enable peer relay regardless of NAT type
	RelayModeOff  RelayMode = "off"  // Never relay transit traffic for other peers (e.g. metered VPS)
)

// PeerRouteHop configures one outbound hop in a source-controlled multi-hop path.
// Target is the peer reached by this hop; Proto optionally locks the hop's transport protocol ("" means auto).
type PeerRouteHop struct {
	Target PublicKey      `json:"target"`
	Proto  TransportProto `json:"proto,omitempty"`
}

// PeerRelayHopSpec is the LocalAPI / RPC / CLI payload item describing one hop in a configured peer path.
type PeerRelayHopSpec struct {
	Peer     string         `json:"peer"`
	Protocol TransportProto `json:"protocol,omitempty"`
}

// PeerLink reports a verified direct L4/L7 link, smoothed RTT, jitter, and packet loss rate to a neighbor peer.
type PeerLink struct {
	DatagramBudget  DatagramBudget   `json:"datagramBudget,omitzero"` // AckTier wire bytes, before mesh encapsulation is deducted.
	Target          PublicKey        `json:"target"`
	RTTMillis       float64          `json:"rttMillis"`
	JitterMillis    float64          `json:"jitterMillis,omitempty"`
	LossRate        float64          `json:"lossRate,omitempty"` // 0.0 .. 1.0
	Proto           TransportProto   `json:"proto,omitempty"`
	Protos          []TransportProto `json:"protos,omitempty"`
	Delivery        PathDelivery     `json:"pathDelivery,omitzero"`
	ReverseDelivery PathDelivery     `json:"reversePathDelivery,omitzero"`
	Load            PathLoad         `json:"pathLoad,omitzero"`
	ReverseLoad     PathLoad         `json:"reversePathLoad,omitzero"`
}

// DatagramBudget describes the maximum AckTier frame payload of the
// reporting node's selected endpoint in each datagram transport.
type DatagramBudget struct {
	UDP uint16 `json:"udp,omitempty"`
	HY2 uint16 `json:"hy2,omitempty"`
}

// EffectiveCostMs computes the quality-adjusted link cost in ms (penalizing jitter and packet loss).
func (pl PeerLink) EffectiveCostMs() float64 {
	rtt := pl.RTTMillis
	if rtt <= 0 {
		rtt = 10.0
	}
	loss := pl.ReverseDelivery.LossForRouting(pl.Delivery.LossForRouting(max(pl.LossRate, pl.Load.Loss, pl.ReverseLoad.Loss)))
	return rtt + 2.0*pl.JitterMillis + 300.0*loss + max(pl.Load.PenaltyMs(), pl.ReverseLoad.PenaltyMs())
}

// Overlay & special IP ranges used to separate destination routing from source-IP authorization.
var (
	OverlayIPv4Prefix   = netip.MustParsePrefix("100.64.0.0/10")
	OverlayIPv6Prefix   = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
	loopbackIPv4Prefix  = netip.MustParsePrefix("127.0.0.0/8")
	loopbackIPv6Prefix  = netip.MustParsePrefix("::1/128")
	linkLocalIPv4Prefix = netip.MustParsePrefix("169.254.0.0/16")
	linkLocalIPv6Prefix = netip.MustParsePrefix("fe80::/10")
	multicastIPv4Prefix = netip.MustParsePrefix("224.0.0.0/4")
	multicastIPv6Prefix = netip.MustParsePrefix("ff00::/8")
	thisNetIPv4Prefix   = netip.MustParsePrefix("0.0.0.0/8")
)

// IsOverlayAddr reports whether ip belongs to the legacy overlay pools.
func IsOverlayAddr(ip netip.Addr) bool {
	return (Overlay{}).Contains(ip)
}

// IsSpecialNonRoutableAddr reports whether ip is loopback, unspecified, link-local, multicast, or broadcast.
func IsSpecialNonRoutableAddr(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	if ip.Is4() {
		a4 := ip.As4()
		if a4[0] == 0 || (a4[0] == 255 && a4[1] == 255 && a4[2] == 255 && a4[3] == 255) {
			return true
		}
	}
	return false
}

// OverlapsOverlayOrSpecial reports whether a non-default CIDR (pfx.Bits() > 0) overlaps overlay,
// loopback, link-local, unspecified, or multicast space and therefore must not be approved as a subnet route.
func OverlapsOverlayOrSpecial(pfx netip.Prefix) bool {
	return (Overlay{}).OverlapsOrSpecial(pfx)
}

// OverlapsOrSpecial rejects non-default subnet routes that overlap this
// network's pools or addresses inappropriate for subnet routing.
func (o Overlay) OverlapsOrSpecial(pfx netip.Prefix) bool {
	if !pfx.IsValid() {
		return true
	}
	if pfx.Addr().Is4In6() {
		return true // Reject ambiguous mapped routes; use a native IPv4 CIDR.
	}
	pfx = pfx.Masked()
	if pfx.Bits() == 0 {
		return false
	}
	if o.Overlaps(pfx) {
		return true
	}
	if pfx.Addr().Is4() {
		return pfx.Overlaps(loopbackIPv4Prefix) ||
			pfx.Overlaps(linkLocalIPv4Prefix) ||
			pfx.Overlaps(multicastIPv4Prefix) ||
			pfx.Overlaps(thisNetIPv4Prefix)
	}
	return pfx.Overlaps(loopbackIPv6Prefix) ||
		pfx.Overlaps(linkLocalIPv6Prefix) ||
		pfx.Overlaps(multicastIPv6Prefix)
}

// IPv6Support is a registration hint; an empty value means unreported.
type IPv6Support string

const (
	IPv6Supported   IPv6Support = "supported"
	IPv6Unavailable IPv6Support = "unavailable"
)

// PeerNode represents a device in the AckTier overlay network.
type PeerNode struct {
	ID               NodeID         `json:"id"`
	Name             string         `json:"name"`
	Hostname         string         `json:"hostname"`
	OS               string         `json:"os"`
	IPv6Support      IPv6Support    `json:"ipv6Support,omitempty"`
	NAT              NATReport      `json:"nat,omitzero"`
	MachineKey       PublicKey      `json:"machineKey,omitempty"`
	NodeKey          PublicKey      `json:"nodeKey"`
	IPv4             netip.Addr     `json:"ipv4"`
	IPv6             netip.Addr     `json:"ipv6"`
	TransportPorts   TransportPorts `json:"transportPorts,omitempty"`
	Endpoints        []Endpoint     `json:"endpoints,omitempty"`
	Links            []PeerLink     `json:"links,omitzero"` // nil means unreported; an empty list is a known report with no links.
	AllowedIPs       []netip.Prefix `json:"allowedIPs,omitempty"`
	AdvertisedRoutes []netip.Prefix `json:"advertisedRoutes,omitempty"`
	ApprovedRoutes   []netip.Prefix `json:"approvedRoutes,omitempty"`
	CanRelay         bool           `json:"canRelay,omitempty"`
	MeshSourceRoute  bool           `json:"meshSourceRoute,omitempty"`
	PreferredRelayID string         `json:"preferredRelayId,omitempty"`
	ControlViaRelay  string         `json:"controlViaRelay,omitempty"`
	ControlMapPath   string         `json:"controlMapPath,omitempty"` // Path of the node's validated NetMap stream.
	Tags             []string       `json:"tags,omitempty"`
	Online           bool           `json:"online"`
	KeyRevoked       bool           `json:"keyRevoked,omitempty"` // Admin view: excluded from NetMaps until recovery with a new key.
	LastSeen         time.Time      `json:"lastSeen"`
	CreatedAt        time.Time      `json:"createdAt"`
}

// FilterAction defines whether a matched packet is accepted or dropped.
type FilterAction string

const (
	FilterAccept FilterAction = "accept"
	FilterDrop   FilterAction = "drop"
)

// FilterRule represents a compiled packet filter rule enforced on the client data plane.
type FilterRule struct {
	Action       FilterAction   `json:"action"`
	SrcPrefixes  []netip.Prefix `json:"srcPrefixes"`
	DstPrefixes  []netip.Prefix `json:"dstPrefixes"`
	IPProto      uint8          `json:"ipProto,omitempty"` // 0=any, 1=ICMP, 6=TCP, 17=UDP, 58=ICMPv6
	DstPortStart uint16         `json:"dstPortStart,omitempty"`
	DstPortEnd   uint16         `json:"dstPortEnd,omitempty"`
}

// ACLGrantEntry defines one human-readable access rule in the central Zero-Trust ACL policy.
// Example: Action="accept", Src=["tag:dev", "alpha-node"], Proto="tcp", Dst=["tag:prod:80,443", "192.168.10.0/24:8000-9000"]
type ACLGrantEntry struct {
	Action string   `json:"action"`          // "accept" | "drop" (default "accept")
	Src    []string `json:"src"`             // "*", "tag:name", "group:name", node-name, IP, or CIDR
	Proto  string   `json:"proto,omitempty"` // "", "*", "tcp", "udp", "icmp"
	Dst    []string `json:"dst"`             // "<selector>:<port|start-end|*>"
}

// ACLPolicy represents the centralized Zero-Trust Access Control Policy managed on acktier-server.
type ACLPolicy struct {
	Groups map[string][]string `json:"groups,omitempty"` // "group:ops": ["admin-pc", "tag:admin"]
	Hosts  map[string]string   `json:"hosts,omitempty"`  // "corp-lan": "192.168.10.0/24"
	ACLs   []ACLGrantEntry     `json:"acls"`             // If empty, default allow-all within overlay
}

// RelayNode describes an official or self-hosted relay & STUN server.
type RelayNode struct {
	ID          string `json:"id"`
	Region      string `json:"region"`
	Host        string `json:"host"`
	RelayAddr   string `json:"relayAddr"`             // TCP/HTTP/TLS relay address host:port
	STUNAddr    string `json:"stunAddr"`              // Primary UDP STUN address host:port
	STUNAltAddr string `json:"stunAltAddr,omitempty"` // Secondary UDP STUN port for Cone vs Symmetric NAT detection
	UseTLS      bool   `json:"useTLS,omitempty"`
}

// DNSConfig holds MagicDNS and split-DNS settings distributed by the control server.
type DNSConfig struct {
	EnableMagicDNS bool     `json:"enableMagicDNS"`
	MagicDNSSuffix string   `json:"magicDNSSuffix"` // e.g., "ack.internal"
	Nameservers    []string `json:"nameservers,omitempty"`
}

// NetMap is the complete topological and security snapshot pushed to a specific node.
type NetMap struct {
	Revision     uint64       `json:"revision"`
	Self         PeerNode     `json:"self"`
	Peers        []PeerNode   `json:"peers"`
	Relays       []RelayNode  `json:"relays"`
	PacketFilter []FilterRule `json:"packetFilter,omitempty"`
	DNS          DNSConfig    `json:"dns"`
	Overlay      Overlay      `json:"overlay,omitzero"`
	UpdatedAt    time.Time    `json:"updatedAt"`

	// In owner-locked networks, only the signed authorization supplies
	// identities and policy. The rest of the map carries connection hints.
	OwnerNetworkID     string              `json:"ownerNetworkId,omitempty"`
	OwnerAuthorization *OwnerAuthorization `json:"ownerAuthorization,omitempty"`
	CenterNodeKey      PublicKey           `json:"centerNodeKey,omitzero"` // Display hint linking the control endpoint to an approved member.
}

// OwnerAuthorization carries the exact payload bytes signed by the network owner.
type OwnerAuthorization struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

// OwnerJoinRequest is unverified registration metadata for owner review.
type OwnerJoinRequest struct {
	NodeKey          PublicKey      `json:"nodeKey"`
	Hostname         string         `json:"hostname"`
	OS               string         `json:"os,omitempty"`
	IPv6Support      IPv6Support    `json:"ipv6Support,omitempty"`
	LastSeen         time.Time      `json:"lastSeen,omitzero"`
	TransportPorts   TransportPorts `json:"transportPorts,omitempty"`
	Endpoints        []Endpoint     `json:"endpoints,omitempty"`
	AdvertisedRoutes []netip.Prefix `json:"advertisedRoutes,omitempty"`
}

// PreAuthKey allows unattended or automated node registration onto the control plane.
type PreAuthKey struct {
	ID        string    `json:"id"`
	Key       string    `json:"key,omitempty"` // Only returned when the key is created.
	Label     string    `json:"label,omitempty"`
	Reusable  bool      `json:"reusable"`
	Direct    bool      `json:"direct,omitempty"` // One-time managed invitation.
	Ephemeral bool      `json:"ephemeral"`
	Revoked   bool      `json:"revoked"`
	UsedCount int       `json:"usedCount"`
	Tags      []string  `json:"tags,omitempty"`
	ExpiresAt time.Time `json:"expiresAt"`
	CreatedAt time.Time `json:"createdAt"`
}

// RegisterRequest is sent by acktierd to register or authenticate a node.
type RegisterRequest struct {
	MachineKey       PublicKey         `json:"machineKey"`
	NodeKey          PublicKey         `json:"nodeKey"`
	AuthKey          string            `json:"authKey,omitempty"`
	InviteRecovery   string            `json:"inviteRecovery,omitempty"` // Device-derived secret for retrying a lost registration reply.
	Hostname         string            `json:"hostname"`
	OS               string            `json:"os"`
	IPv6Support      IPv6Support       `json:"ipv6Support,omitempty"`
	TransportPorts   TransportPorts    `json:"transportPorts,omitempty"`
	Endpoints        []Endpoint        `json:"endpoints,omitempty"`
	AdvertisedRoutes []netip.Prefix    `json:"advertisedRoutes,omitzero"` // Omitted preserves existing routes; [] withdraws all.
	CanRelay         bool              `json:"canRelay,omitempty"`
	MeshSourceRoute  bool              `json:"meshSourceRoute,omitempty"`
	PreferredRelayID string            `json:"preferredRelayId,omitempty"`
	OwnerNetworkID   string            `json:"ownerNetworkId,omitempty"`
	KeylessProof     *KeylessJoinProof `json:"keylessProof,omitempty"`
}

// OwnerTrustInfo advertises the center's public owner verifying key over HTTPS
// so new clients can pin owner trust on first enrollment without trust.json.
type OwnerTrustInfo struct {
	OwnerNetworkID string `json:"ownerNetworkId"`
	OwnerPublicKey string `json:"ownerPublicKey"`
	MinimumVersion uint64 `json:"minimumVersion"`
}

// KeylessJoinChallenge binds a short-lived registration challenge to the
// center's configured owner network.
type KeylessJoinChallenge struct {
	Challenge      string    `json:"challenge"`
	ServerKey      PublicKey `json:"serverKey"`
	OwnerNetworkID string    `json:"ownerNetworkId"`
	OwnerPublicKey string    `json:"ownerPublicKey,omitempty"`
	MinimumVersion uint64    `json:"minimumVersion,omitempty"`
}

// KeylessJoinProof authenticates both device keys without an enrollment code.
// Recovery lets the same device retry if it loses its first response.
type KeylessJoinProof struct {
	Challenge string `json:"challenge"`
	Recovery  string `json:"recovery"`
	MAC       []byte `json:"mac,omitempty"`
}

// RegisterResponse returns the node token and initial NetMap upon registration.
type RegisterResponse struct {
	NodeToken string `json:"nodeToken"`
	NetMap    NetMap `json:"netMap"`
}

// HeartbeatRequest updates dynamic endpoint, link-state RTT, and routing state of an authenticated node.
type HeartbeatRequest struct {
	NodeKey          PublicKey      `json:"nodeKey"`
	TransportPorts   TransportPorts `json:"transportPorts,omitempty"`
	Endpoints        []Endpoint     `json:"endpoints,omitempty"`
	Links            []PeerLink     `json:"links,omitzero"`            // nil leaves links unchanged; an empty array withdraws all links.
	AdvertisedRoutes []netip.Prefix `json:"advertisedRoutes,omitzero"` // Same semantics as RegisterRequest.
	CanRelay         bool           `json:"canRelay,omitempty"`
	MeshSourceRoute  bool           `json:"meshSourceRoute,omitempty"`
	PreferredRelayID string         `json:"preferredRelayId,omitempty"`
	ControlViaRelay  string         `json:"controlViaRelay,omitempty"`
	ControlMapPath   string         `json:"controlMapPath,omitempty"`
	OwnerNetworkID   string         `json:"ownerNetworkId,omitempty"`
	NAT              NATReport      `json:"nat,omitzero"`
}

// MaxControlMessageBytes is the shared upper bound for JSON control responses
// (RegisterResponse and NDJSON MapStreamEvent lines) between center and nodes.
const MaxControlMessageBytes = 4 * 1024 * 1024

// MapStreamEvent is streamed over NDJSON from acktier-server to acktierd.
type MapStreamEvent struct {
	Type     string  `json:"type"` // "netmap" | "keepalive"
	NetMap   *NetMap `json:"netMap,omitempty"`
	Revision uint64  `json:"revision,omitempty"` // current topology revision on keepalives
	SentAt   int64   `json:"sentAt"`
}
