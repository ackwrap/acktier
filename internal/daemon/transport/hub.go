package transport

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/ackwrap/acktier/pkg/types"
)

// BatchPacketHandler receives complete frames from a specific stream instance.
// Packet slices may be overwritten after the callback returns.
type BatchPacketHandler func(pkts [][]byte, src types.Endpoint, connID uint64)

type plainTCPStream interface {
	TCPConnectionID(addr string) uint64
	SendTCPConnectionBatch(ctx context.Context, addr string, connID uint64, pkts [][]byte) (int, error)
}

// TCPConnectionID returns the active plain TCP connection instance at ep.
func (h *Hub) TCPConnectionID(ep types.Endpoint) uint64 {
	if d, ok := h.Driver(ep.Proto).(plainTCPStream); ok && ep.Proto == types.ProtoTCP {
		return d.TCPConnectionID(ep.Addr)
	}
	return 0
}

// SendTCPConnectionBatch writes to the specified plain TCP connection without redialing.
func (h *Hub) SendTCPConnectionBatch(ctx context.Context, ep types.Endpoint, connID uint64, pkts [][]byte) (int, error) {
	if d, ok := h.Driver(ep.Proto).(plainTCPStream); ok && ep.Proto == types.ProtoTCP {
		return d.SendTCPConnectionBatch(ctx, ep.Addr, connID, pkts)
	}
	return 0, net.ErrClosed
}

type batchReceiver interface {
	SetBatchHandler(BatchPacketHandler)
}

type laneReadyNotifier interface {
	SetLaneReadyHandler(func(peer types.PublicKey, ep types.Endpoint, connID uint64))
}

type multiLanePeerDriver interface {
	BeginLaneProbe(addr string, connID uint64, peer types.PublicKey) uint64
	LaneProbeRole(addr string, id uint64) bool
	AcceptLaneChallenge(addr string, id uint64, peer types.PublicKey, fast bool) bool
	ConfirmLaneProbe(addr string, connID uint64, peer types.PublicKey, nonce uint64) bool
	HasPeerLane(addr string, peer types.PublicKey, exceptID uint64) bool
	StreamConnInfoForID(addr string, connID uint64) (uint64, [32]byte, bool)
	IsConnTxBound(addr string, connID uint64, peer types.PublicKey) bool
	SelectPeerConn(peer types.PublicKey, dialAddr string, priority bool, flowSlot uint8) (connID uint64, connAddr string, bound bool)
	SendConnPacket(ctx context.Context, addr string, connID uint64, pkt []byte) error
	SendPeerBatch(ctx context.Context, peer types.PublicKey, addr string, pkts [][]byte) (int, error)
}

type streamPeerBinder interface {
	MarkAuthenticated(addr string, connID uint64)
	StreamConnInfo(addr string) (uint64, [32]byte, bool)
	BindPeerRx(addr string, connID uint64, peer types.PublicKey) bool
	BindPeerTx(addr string, connID uint64, peer types.PublicKey) bool
	BoundPeerRx(addr string, connID uint64) (types.PublicKey, bool)
	BoundTxConnID(addr string, peer types.PublicKey) (uint64, bool)
	SendBoundBatch(ctx context.Context, addr string, connID uint64, peer types.PublicKey, pkts [][]byte) (int, error)
	DisconnectPeer(peer types.PublicKey)
}

// Hub dispatches AckTier frames through the enabled peer transports.
type Hub struct {
	mu           sync.Mutex // Serializes registration, batch handler attachment, and close.
	drivers      atomic.Pointer[driverTable]
	onBatch      BatchPacketHandler
	onLaneReady  func(peer types.PublicKey, ep types.Endpoint, connID uint64)
	listenErrors map[types.TransportProto]string
}

type driverTable map[types.TransportProto]Driver

func NewHub() *Hub {
	return new(Hub)
}

func (h *Hub) snapshot() driverTable {
	if drivers := h.drivers.Load(); drivers != nil {
		return *drivers
	}
	return nil
}

func (h *Hub) Register(d Driver) {
	if d == nil {
		return
	}
	h.mu.Lock()
	if h.onBatch != nil {
		if br, ok := d.(batchReceiver); ok {
			br.SetBatchHandler(h.onBatch)
		}
	}
	if h.onLaneReady != nil {
		if lr, ok := d.(laneReadyNotifier); ok {
			lr.SetLaneReadyHandler(h.onLaneReady)
		}
	}
	current := h.snapshot()
	next := make(driverTable, len(current)+1)
	maps.Copy(next, current)
	next[d.Proto()] = d
	h.drivers.Store(&next)
	delete(h.listenErrors, d.Proto())
	h.mu.Unlock()
}

func (h *Hub) Remove(protocol types.TransportProto) {
	h.mu.Lock()
	current := h.snapshot()
	driver := current[protocol]
	if driver != nil {
		next := maps.Clone(current)
		delete(next, protocol)
		h.drivers.Store(&next)
	}
	delete(h.listenErrors, protocol)
	h.mu.Unlock()
	if driver != nil {
		_ = driver.Close()
	}
}

func (h *Hub) SetListenError(protocol types.TransportProto, detail string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.listenErrors == nil {
		h.listenErrors = make(map[types.TransportProto]string)
	}
	h.listenErrors[protocol] = detail
}

func (h *Hub) ListenErrors() map[types.TransportProto]string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return maps.Clone(h.listenErrors)
}

// SetBatchHandler attaches an optional buffered-batch receive callback to all current and future supporting drivers.
func (h *Hub) SetBatchHandler(fn BatchPacketHandler) {
	h.mu.Lock()
	h.onBatch = fn
	drivers := h.snapshot()
	h.mu.Unlock()
	for _, d := range drivers {
		if br, ok := d.(batchReceiver); ok {
			br.SetBatchHandler(fn)
		}
	}
}

// SetLaneReadyHandler attaches a callback invoked when a stream driver opens an extra outbound lane.
func (h *Hub) SetLaneReadyHandler(fn func(peer types.PublicKey, ep types.Endpoint, connID uint64)) {
	h.mu.Lock()
	h.onLaneReady = fn
	drivers := h.snapshot()
	h.mu.Unlock()
	for _, d := range drivers {
		if lr, ok := d.(laneReadyNotifier); ok {
			lr.SetLaneReadyHandler(fn)
		}
	}
}

func (h *Hub) BeginLaneProbe(ep types.Endpoint, connID uint64, peer types.PublicKey) uint64 {
	if m, ok := h.Driver(ep.Proto).(multiLanePeerDriver); ok {
		return m.BeginLaneProbe(ep.Addr, connID, peer)
	}
	return 0
}

func (h *Hub) ConfirmLaneProbe(ep types.Endpoint, connID uint64, peer types.PublicKey, nonce uint64) bool {
	m, ok := h.Driver(ep.Proto).(multiLanePeerDriver)
	return ok && m.ConfirmLaneProbe(ep.Addr, connID, peer, nonce)
}

func (h *Hub) LaneProbeRole(ep types.Endpoint, id uint64) bool {
	m, ok := h.Driver(ep.Proto).(multiLanePeerDriver)
	return ok && m.LaneProbeRole(ep.Addr, id)
}

func (h *Hub) AcceptLaneChallenge(ep types.Endpoint, id uint64, peer types.PublicKey, fast bool) bool {
	m, ok := h.Driver(ep.Proto).(multiLanePeerDriver)
	return ok && m.AcceptLaneChallenge(ep.Addr, id, peer, fast)
}

func (h *Hub) HasPeerLane(ep types.Endpoint, peer types.PublicKey, exceptID uint64) bool {
	m, ok := h.Driver(ep.Proto).(multiLanePeerDriver)
	return ok && m.HasPeerLane(ep.Addr, peer, exceptID)
}

// CanScheduleStream reports driver capability, independent of socket handshake
// state. A flow uses the same FIFO before and after its first authenticated lane.
func (h *Hub) CanScheduleStream(proto types.TransportProto) bool {
	if proto != types.ProtoTCP && proto != types.ProtoAnyTLS {
		return false
	}
	_, ok := h.Driver(proto).(multiLanePeerDriver)
	return ok
}

// StreamConnInfoForID returns exact connID's unique instance ID and TLS EKM channel binding.
func (h *Hub) StreamConnInfoForID(ep types.Endpoint, connID uint64) (uint64, [32]byte, bool) {
	if m, ok := h.Driver(ep.Proto).(multiLanePeerDriver); ok {
		return m.StreamConnInfoForID(ep.Addr, connID)
	}
	return h.StreamConnInfo(ep)
}

// IsStreamConnTxBound reports whether exact connID is mutually bound (rx & tx) to peer.
func (h *Hub) IsStreamConnTxBound(ep types.Endpoint, connID uint64, peer types.PublicKey) bool {
	if m, ok := h.Driver(ep.Proto).(multiLanePeerDriver); ok {
		return m.IsConnTxBound(ep.Addr, connID, peer)
	}
	id, ok := h.BoundStreamTxConnID(ep, peer)
	return ok && id == connID
}

// SelectPeerConn selects a stream lane for (peer, ep, priority, flowSlot), returning its connID,
// actual connection address key, and whether it is mutually EKM-bound to peer.
func (h *Hub) SelectPeerConn(ep types.Endpoint, peer types.PublicKey, priority bool, flowSlot uint8) (uint64, string, bool) {
	if m, ok := h.Driver(ep.Proto).(multiLanePeerDriver); ok {
		return m.SelectPeerConn(peer, ep.Addr, priority, flowSlot)
	}
	if id, ok := h.BoundStreamTxConnID(ep, peer); ok {
		return id, ep.Addr, true
	}
	return h.TCPConnectionID(ep), ep.Addr, false
}

// SendConnPacket sends a control packet (such as PacketMeshBind) over an exact connID.
func (h *Hub) SendConnPacket(ctx context.Context, ep types.Endpoint, connID uint64, pkt []byte) error {
	if m, ok := h.Driver(ep.Proto).(multiLanePeerDriver); ok && connID != 0 {
		return m.SendConnPacket(ctx, ep.Addr, connID, pkt)
	}
	if connID != 0 {
		return net.ErrClosed
	}
	return h.Send(ctx, ep, pkt)
}

// SendPeerBatch dispatches frames for peer across the peer's multi-lane pool when supported.
func (h *Hub) SendPeerBatch(ctx context.Context, peer types.PublicKey, ep types.Endpoint, pkts [][]byte) (int, error) {
	if m, ok := h.Driver(ep.Proto).(multiLanePeerDriver); ok && !peer.IsZero() {
		return m.SendPeerBatch(ctx, peer, ep.Addr, pkts)
	}
	return h.SendBatch(ctx, ep, pkts)
}

// MarkStreamAuthenticated signals that ep has passed peer authentication so
// inbound stream drivers may upgrade from their pre-auth 4 KiB buffer.
func (h *Hub) MarkStreamAuthenticated(ep types.Endpoint, connID uint64) {
	if b, ok := h.Driver(ep.Proto).(streamPeerBinder); ok {
		b.MarkAuthenticated(ep.Addr, connID)
	}
}

// StreamConnInfo returns the active encrypted stream's unique connID and TLS EKM channel binding.
func (h *Hub) StreamConnInfo(ep types.Endpoint) (uint64, [32]byte, bool) {
	if b, ok := h.Driver(ep.Proto).(streamPeerBinder); ok {
		return b.StreamConnInfo(ep.Addr)
	}
	return 0, [32]byte{}, false
}

// BindStreamRx binds an authenticated peer NodeKey for inbound PacketMeshBound frames on exact connID.
func (h *Hub) BindStreamRx(ep types.Endpoint, connID uint64, peer types.PublicKey) bool {
	if b, ok := h.Driver(ep.Proto).(streamPeerBinder); ok {
		return b.BindPeerRx(ep.Addr, connID, peer)
	}
	return false
}

// BindStreamTx marks exact connID as mutually confirmed for outbound PacketMeshBound frames to peer.
func (h *Hub) BindStreamTx(ep types.Endpoint, connID uint64, peer types.PublicKey) bool {
	if b, ok := h.Driver(ep.Proto).(streamPeerBinder); ok {
		return b.BindPeerTx(ep.Addr, connID, peer)
	}
	return false
}

// BoundStreamRxPeer returns the peer NodeKey bound for inbound frames on an active encrypted stream.
func (h *Hub) BoundStreamRxPeer(ep types.Endpoint, connID uint64) (types.PublicKey, bool) {
	if b, ok := h.Driver(ep.Proto).(streamPeerBinder); ok {
		return b.BoundPeerRx(ep.Addr, connID)
	}
	return types.PublicKey{}, false
}

// BoundStreamTxConnID returns the active connID if ep is mutually bound (rx & tx) to peer.
func (h *Hub) BoundStreamTxConnID(ep types.Endpoint, peer types.PublicKey) (uint64, bool) {
	if b, ok := h.Driver(ep.Proto).(streamPeerBinder); ok {
		return b.BoundTxConnID(ep.Addr, peer)
	}
	return 0, false
}

// SendBoundBatch writes PacketMeshBound frames ONLY to the exact mutually-bound connID without redialing.
func (h *Hub) SendBoundBatch(ctx context.Context, ep types.Endpoint, connID uint64, peer types.PublicKey, pkts [][]byte) (int, error) {
	b, ok := h.Driver(ep.Proto).(streamPeerBinder)
	if !ok {
		return 0, fmt.Errorf("transport: protocol %q does not support bound streams", ep.Proto)
	}
	return b.SendBoundBatch(ctx, ep.Addr, connID, peer, pkts)
}

// DisconnectBoundPeer immediately closes any encrypted peer stream connections bound to a revoked peer.
func (h *Hub) DisconnectBoundPeer(peer types.PublicKey) {
	if peer.IsZero() {
		return
	}
	for _, d := range h.snapshot() {
		if b, ok := d.(streamPeerBinder); ok {
			b.DisconnectPeer(peer)
		}
	}
}

func (h *Hub) Driver(proto types.TransportProto) Driver {
	return h.snapshot()[proto]
}

func (h *Hub) HasProto(proto types.TransportProto) bool {
	return h.Driver(proto) != nil
}

func (h *Hub) Send(ctx context.Context, ep types.Endpoint, pkt []byte) error {
	d := h.Driver(ep.Proto)
	if d == nil {
		return fmt.Errorf("transport: protocol %q not enabled", ep.Proto)
	}
	return d.Send(ctx, ep.Addr, pkt)
}

// BatchDriver optionally sends multiple complete wire frames to one endpoint.
// It reports the sent prefix; a failed stream write can have delivered part of
// an unconfirmed batch. The caller can retry the remaining sealed frames.
type BatchDriver interface {
	SendBatch(ctx context.Context, addr string, pkts [][]byte) (int, error)
}

func (h *Hub) SendBatch(ctx context.Context, ep types.Endpoint, pkts [][]byte) (int, error) {
	d := h.Driver(ep.Proto)
	if d == nil {
		return 0, fmt.Errorf("transport: protocol %q not enabled", ep.Proto)
	}
	if len(pkts) > 1 {
		if batch, ok := d.(BatchDriver); ok {
			return batch.SendBatch(ctx, ep.Addr, pkts)
		}
	}
	for i, pkt := range pkts {
		if err := ctx.Err(); err != nil {
			return i, err
		}
		if err := d.Send(ctx, ep.Addr, pkt); err != nil {
			return i, err
		}
	}
	return len(pkts), nil
}

// LocalPorts returns a map of active transport protocol -> bound local port string.
func (h *Hub) LocalPorts() map[types.TransportProto]string {
	drivers := h.snapshot()
	out := make(map[types.TransportProto]string, len(drivers))
	for proto, d := range drivers {
		addr := d.LocalAddr()
		if _, port, err := net.SplitHostPort(addr); err == nil && port != "0" && port != "" {
			out[proto] = port
		}
	}
	return out
}

// LocalPortNums returns a map of active transport protocol -> bound local port number (1-65535).
func (h *Hub) LocalPortNums() types.TransportPorts {
	return h.LocalPortsOn(netip.Addr{})
}

// LocalPortsOn reports listening ports reachable on a particular host address.
// An invalid address reports all listening ports.
func (h *Hub) LocalPortsOn(ip netip.Addr) types.TransportPorts {
	drivers := h.snapshot()
	var out types.TransportPorts
	for proto, d := range drivers {
		host, portStr, err := net.SplitHostPort(d.LocalAddr())
		if err != nil {
			continue
		}
		if ip.IsValid() {
			bindIP, err := netip.ParseAddr(host)
			if err != nil || !boundFamilies(d, bindIP).accepts(ip) || (!bindIP.IsUnspecified() && bindIP.Unmap() != ip.Unmap()) {
				continue
			}
		}
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			continue
		}
		if out == nil {
			out = make(types.TransportPorts, len(drivers))
		}
		out[proto] = uint16(p)
	}
	return out
}

// LocalEndpoints enumerates host IP addresses combined with every active transport driver's listening port.
func (h *Hub) LocalEndpoints(excludeIfName string, extraPublic []types.Endpoint) []types.Endpoint {
	var out []types.Endpoint
	seen := make(map[types.Endpoint]bool)
	add := func(ep types.Endpoint) {
		if ep.Addr != "" && !seen[ep] {
			seen[ep] = true
			out = append(out, ep)
		}
	}

	for _, ep := range extraPublic {
		add(ep)
	}

	// Explicit binds must not advertise the same port on other interfaces.
	type wildcard struct {
		port     string
		families listenerFamilies
	}
	wildcardPorts := make(map[types.TransportProto]wildcard)
	drivers := h.snapshot()
	for _, proto := range types.PeerTransports() {
		d := drivers[proto]
		if d == nil {
			continue
		}
		host, port, err := net.SplitHostPort(d.LocalAddr())
		if err != nil || port == "0" || port == "" {
			continue
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			continue
		}
		if ip.IsUnspecified() {
			wildcardPorts[d.Proto()] = wildcard{port, boundFamilies(d, ip)}
			continue
		}
		add(types.Endpoint{Proto: d.Proto(), Addr: net.JoinHostPort(ip.String(), port), IsLAN: ip.IsPrivate()})
	}
	if len(wildcardPorts) == 0 {
		return out
	}

	// Enumerate non-loopback interfaces for wildcard listeners.
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		if !peerLANInterface(iface.Name, excludeIfName, iface.Flags) {
			continue
		}
		addrs, _ := iface.Addrs()
		var publicV6, advertised []netip.Addr
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if ip.IsLinkLocalUnicast() || ip.IsLoopback() {
				continue
			}
			if isPreferredPublicIPv6(ip) {
				publicV6 = append(publicV6, ip)
			} else if ip.IsGlobalUnicast() {
				advertised = append(advertised, ip)
			}
		}
		if len(publicV6) > 0 {
			advertised = append(advertised, FilterPreferredIPv6(classifyInterfaceIPv6(iface.Name, publicV6), defaultMaxPreferredIPv6)...)
		}
		for _, ip := range advertised {
			for _, proto := range types.PeerTransports() {
				bind, ok := wildcardPorts[proto]
				if !ok || !bind.families.accepts(ip) {
					continue
				}
				add(types.Endpoint{
					Proto: proto,
					Addr:  net.JoinHostPort(ip.String(), bind.port),
					IsLAN: ip.IsPrivate(),
				})
			}
		}
	}
	return out
}

// ResetConnections closes active peer stream sessions across all drivers without closing bound listeners/sockets.
func (h *Hub) ResetConnections() {
	type resetter interface {
		ResetConnections()
	}
	for _, d := range h.snapshot() {
		if r, ok := d.(resetter); ok {
			r.ResetConnections()
		}
	}
}

func (h *Hub) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if drivers := h.drivers.Swap(nil); drivers != nil {
		for _, d := range *drivers {
			_ = d.Close()
		}
	}
	return nil
}
