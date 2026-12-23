package exitstream

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

const (
	DefaultMaxStreamsPerPeer = 256
	DefaultMaxTotalStreams   = 2048
	upstreamDialTimeout      = 8 * time.Second
	bridgeBufSize            = 64 << 10
)

var bridgeBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, bridgeBufSize)
		return &b
	},
}

type streamKey struct {
	peer types.PublicKey
	id   uint64
}

type serverStreamEntry struct {
	meta   FlowMeta
	stream *Stream
	cancel context.CancelFunc
	mu     sync.Mutex
	host   net.Conn
}

func (e *serverStreamEntry) setHost(c net.Conn) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cancel == nil {
		_ = c.Close()
		return false
	}
	e.host = c
	return true
}

func (e *serverStreamEntry) closeHost() {
	e.mu.Lock()
	if e.cancel != nil {
		e.cancel()
		e.cancel = nil
	}
	h := e.host
	e.host = nil
	e.mu.Unlock()
	if h != nil {
		_ = h.Close()
	}
}

type Options struct {
	SendBatch    func(peer types.PublicKey, frames [][]byte)
	AllowFlow    func(peer types.PublicKey, meta FlowMeta) bool
	DialUpstream func(ctx context.Context, peer types.PublicKey, meta FlowMeta) (net.Conn, error)
	MaxWindow    uint32
	MaxPerPeer   int
	MaxTotal     int
}

// Manager multiplexes exit-node TCP byte streams over authenticated peer data
// frames while enforcing per-flow ACLs, symmetric return routes, bounded memory
// windows, and fair per-stream scheduling.
type Manager struct {
	sendBatch  func(types.PublicKey, [][]byte)
	allowFlow  func(types.PublicKey, FlowMeta) bool
	dialUp     func(context.Context, types.PublicKey, FlowMeta) (net.Conn, error)
	maxWindow  uint32
	maxPerPeer int
	maxTotal   int

	mu          sync.RWMutex
	closed      bool
	streams     map[streamKey]*Stream
	serverFlows map[streamKey]*serverStreamEntry
	serverCount map[types.PublicKey]int
	serverTotal int
	schedulers  map[types.PublicKey]*peerScheduler
}

func NewManager(opts Options) *Manager {
	maxWin := opts.MaxWindow
	if maxWin == 0 {
		maxWin = DefaultMaxWindow
	}
	maxPer := opts.MaxPerPeer
	if maxPer <= 0 {
		maxPer = DefaultMaxStreamsPerPeer
	}
	maxTot := opts.MaxTotal
	if maxTot <= 0 {
		maxTot = DefaultMaxTotalStreams
	}
	return &Manager{
		sendBatch:   opts.SendBatch,
		allowFlow:   opts.AllowFlow,
		dialUp:      opts.DialUpstream,
		maxWindow:   maxWin,
		maxPerPeer:  maxPer,
		maxTotal:    maxTot,
		streams:     make(map[streamKey]*Stream),
		serverFlows: make(map[streamKey]*serverStreamEntry),
		serverCount: make(map[types.PublicKey]int),
		schedulers:  make(map[types.PublicKey]*peerScheduler),
	}
}

func randomStreamID() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	id := binary.BigEndian.Uint64(b[:])
	if id == 0 {
		id = 1
	}
	return id
}

func (m *Manager) schedulerLocked(peer types.PublicKey) *peerScheduler {
	ps := m.schedulers[peer]
	if ps == nil {
		ps = newPeerScheduler()
		m.schedulers[peer] = ps
	}
	return ps
}

func (m *Manager) defaultSender(peer types.PublicKey) BatchSender {
	return BatchSender{
		Send: func(frames [][]byte) {
			if m.sendBatch != nil {
				m.sendBatch(peer, frames)
			}
		},
	}
}

// DialTCP opens an optimistic 0-RTT stream to meta.DstIP:DstPort via exitPeer,
// allowing the caller to complete the local TCP handshake immediately and stream
// the application's first flight (e.g. TLS ClientHello) alongside KindOpen.
func (m *Manager) DialTCP(ctx context.Context, exitPeer types.PublicKey, meta FlowMeta) (net.Conn, error) {
	if exitPeer.IsZero() {
		return nil, errors.New("exitstream: empty exit peer")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	openPayload, ok := EncodeOpenPayload(meta, nil)
	if !ok {
		return nil, errors.New("exitstream: invalid flow address metadata")
	}

	id := randomStreamID()
	key := streamKey{peer: exitPeer, id: id}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, net.ErrClosed
	}
	for m.streams[key] != nil {
		id = randomStreamID()
		key.id = id
	}
	sched := m.schedulerLocked(exitPeer)
	localLabel := netip.AddrPortFrom(meta.SrcIP, meta.SrcPort).String()
	remoteLabel := netip.AddrPortFrom(meta.DstIP, meta.DstPort).String()
	s := newStream(id, meta, localLabel, remoteLabel, m.maxWindow, sched, m.defaultSender(exitPeer), openPayload, false, func() {
		m.removeStream(key)
	})
	m.streams[key] = s
	m.mu.Unlock()

	s.enqueueFramesPrio(true, Frame{
		Kind:     KindOpen,
		StreamID: id,
		Window:   m.maxWindow,
		Payload:  openPayload,
	}.Marshal())
	return s, nil
}

// HandleFrame dispatches an authenticated inbound exitstream frame using default peer routing.
func (m *Manager) HandleFrame(peer types.PublicKey, raw []byte) bool {
	return m.HandleFrameVia(peer, raw, BatchSender{}, false)
}

// HandleFrameVia dispatches an authenticated inbound exitstream frame and binds
// the observed symmetric return route when serving as exit node or when strict
// return routing is active.
func (m *Manager) HandleFrameVia(peer types.PublicKey, raw []byte, reply BatchSender, strict bool) bool {
	f, ok := Parse(raw)
	if !ok || f.StreamID == 0 {
		return false
	}
	if reply.Send == nil {
		reply = m.defaultSender(peer)
	}
	key := streamKey{peer: peer, id: f.StreamID}

	if f.Kind == KindOpen {
		m.handleOpen(key, f, reply)
		return true
	}

	m.mu.RLock()
	s := m.streams[key]
	isServer := m.serverFlows[key] != nil
	if s != nil {
		if isServer || strict {
			r := reply
			s.replySend.Store(&r)
		} else {
			s.replySend.Store(nil)
		}
	}
	m.mu.RUnlock()

	if s == nil {
		// Only send RST for already-confirmed streams so out-of-order 0-RTT
		// initial DATA over datagram paths never aborts an in-flight KindOpen.
		if (f.Kind == KindData || f.Kind == KindFin) && f.Flags&FlagConfirmed != 0 {
			reply.Send([][]byte{Frame{Kind: KindRst, StreamID: f.StreamID}.Marshal()})
		}
		return true
	}
	s.handleFrame(f)
	return true
}

func (m *Manager) handleOpen(key streamKey, f Frame, reply BatchSender) {
	meta, initData, ok := DecodeOpenPayload(f.Payload)
	if !ok || m.allowFlow == nil || m.dialUp == nil {
		reply.Send([][]byte{Frame{Kind: KindRst, StreamID: key.id}.Marshal()})
		return
	}

	m.mu.Lock()
	// Serialize admission with RevalidateFlows: a policy scan must either see
	// this entry or complete before we check the new policy.
	if m.closed || !m.allowFlow(key.peer, meta) {
		m.mu.Unlock()
		reply.Send([][]byte{Frame{Kind: KindRst, StreamID: key.id}.Marshal()})
		return
	}
	if existing := m.streams[key]; existing != nil {
		if m.serverFlows[key] != nil {
			r := reply
			existing.replySend.Store(&r)
			m.mu.Unlock()
			existing.sendOpenAck()
			return
		}
		m.mu.Unlock()
		reply.Send([][]byte{Frame{Kind: KindRst, StreamID: key.id}.Marshal()})
		return
	}
	if m.serverCount[key.peer] >= m.maxPerPeer || m.serverTotal >= m.maxTotal {
		m.mu.Unlock()
		reply.Send([][]byte{Frame{Kind: KindRst, StreamID: key.id}.Marshal()})
		return
	}

	sched := m.schedulerLocked(key.peer)
	localLabel := netip.AddrPortFrom(meta.DstIP, meta.DstPort).String()
	remoteLabel := netip.AddrPortFrom(meta.SrcIP, meta.SrcPort).String()
	ctx, cancel := context.WithTimeout(context.Background(), upstreamDialTimeout)
	var entry *serverStreamEntry
	s := newStream(key.id, meta, localLabel, remoteLabel, m.maxWindow, sched, reply, nil, true, func() {
		m.removeStream(key)
		if entry != nil {
			entry.closeHost()
		}
	})
	r := reply
	s.replySend.Store(&r)
	if f.Window > 0 {
		s.mu.Lock()
		s.peerWindow = f.Window
		s.mu.Unlock()
	}
	entry = &serverStreamEntry{meta: meta, stream: s, cancel: cancel}
	m.streams[key] = s
	m.serverFlows[key] = entry
	m.serverCount[key.peer]++
	m.serverTotal++
	m.mu.Unlock()

	if len(initData) > 0 {
		s.handleFrame(Frame{
			Kind:     KindData,
			StreamID: key.id,
			Seq:      1,
			Window:   f.Window,
			Payload:  initData,
		})
	}
	s.sendOpenAck()

	go m.acceptServerStream(ctx, key, entry)
}

func (s *Stream) sendOpenAck() {
	s.mu.Lock()
	ack := Frame{Kind: KindOpenAck, Flags: FlagConfirmed, StreamID: s.id, Ack: s.ackSeqLocked(), Window: s.availWindowLocked()}
	s.mu.Unlock()
	s.enqueueFramesPrio(true, ack.Marshal())
}

func (m *Manager) acceptServerStream(ctx context.Context, key streamKey, entry *serverStreamEntry) {
	host, err := m.dialUp(ctx, key.peer, entry.meta)
	if err != nil {
		entry.closeHost()
		entry.stream.Abort(err)
		return
	}
	m.mu.Lock()
	active := !m.closed && m.serverFlows[key] == entry
	m.mu.Unlock()
	if !active || !entry.setHost(host) {
		_ = host.Close()
		entry.stream.Abort(net.ErrClosed)
		return
	}
	if tc, ok := host.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
	}
	bridgeStreamAndHost(entry, entry.stream, host)
}

func bridgeStreamAndHost(entry *serverStreamEntry, stream *Stream, host net.Conn) {
	copyHalf := func(dst, src net.Conn) error {
		bp := bridgeBufPool.Get().(*[]byte)
		_, err := io.CopyBuffer(dst, src, *bp)
		bridgeBufPool.Put(bp)
		if err == nil {
			if hc, ok := dst.(interface{ CloseWrite() error }); ok {
				err = hc.CloseWrite()
			}
		}
		if err != nil {
			entry.closeHost()
			stream.Abort(err)
		}
		return err
	}

	upDone := make(chan error, 1)
	go func() { upDone <- copyHalf(host, stream) }()
	downErr := copyHalf(stream, host)
	upErr := <-upDone
	entry.closeHost()
	if downErr == nil && upErr == nil {
		_ = stream.Close()
	} else {
		stream.Abort(io.ErrUnexpectedEOF)
	}
}

func (m *Manager) removeStream(key streamKey) {
	m.mu.Lock()
	delete(m.streams, key)
	if entry := m.serverFlows[key]; entry != nil {
		delete(m.serverFlows, key)
		if c := m.serverCount[key.peer]; c <= 1 {
			delete(m.serverCount, key.peer)
		} else {
			m.serverCount[key.peer] = c - 1
		}
		if m.serverTotal > 0 {
			m.serverTotal--
		}
	}
	m.mu.Unlock()
}

// RevalidateFlows aborts any active server streams whose peer, route, or ACL
// permissions were revoked after a NetMap update.
func (m *Manager) RevalidateFlows() {
	if m.allowFlow == nil {
		return
	}
	var abortList []*serverStreamEntry
	m.mu.Lock()
	for key, entry := range m.serverFlows {
		if !m.allowFlow(key.peer, entry.meta) {
			abortList = append(abortList, entry)
		}
	}
	m.mu.Unlock()
	for _, entry := range abortList {
		entry.closeHost()
		entry.stream.Abort(errors.New("exitstream: flow revoked by policy"))
	}
}

// ResetServerFlows cancels dials and established streams for the selected destinations.
func (m *Manager) ResetServerFlows(peer types.PublicKey, matches func(netip.Addr) bool) {
	var entries []*serverStreamEntry
	m.mu.Lock()
	for key, entry := range m.serverFlows {
		if key.peer == peer && matches(entry.meta.DstIP) {
			entries = append(entries, entry)
		}
	}
	m.mu.Unlock()
	for _, entry := range entries {
		entry.closeHost()
		entry.stream.Abort(net.ErrClosed)
	}
}

// ResetPeer tears down all client and server streams associated with peer.
func (m *Manager) ResetPeer(peer types.PublicKey) {
	var streams []*Stream
	var entries []*serverStreamEntry
	m.mu.Lock()
	for key, s := range m.streams {
		if key.peer == peer {
			streams = append(streams, s)
		}
	}
	for key, e := range m.serverFlows {
		if key.peer == peer {
			entries = append(entries, e)
		}
	}
	delete(m.schedulers, peer)
	m.mu.Unlock()

	for _, e := range entries {
		e.closeHost()
	}
	for _, s := range streams {
		s.abortWithRST(net.ErrClosed, false)
	}
}

// ResetAll tears down all active streams without permanently closing the Manager.
func (m *Manager) ResetAll() {
	m.stopAll(false)
}

// Close permanently shuts down the Manager and tears down all active streams.
func (m *Manager) Close() {
	m.stopAll(true)
}

func (m *Manager) stopAll(permanent bool) {
	var streams []*Stream
	var entries []*serverStreamEntry
	m.mu.Lock()
	if permanent {
		m.closed = true
	}
	for _, s := range m.streams {
		streams = append(streams, s)
	}
	for _, e := range m.serverFlows {
		entries = append(entries, e)
	}
	clear(m.schedulers)
	m.mu.Unlock()

	for _, e := range entries {
		e.closeHost()
	}
	for _, s := range streams {
		s.abortWithRST(net.ErrClosed, false)
	}
}
