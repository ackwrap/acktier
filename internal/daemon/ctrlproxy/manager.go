package ctrlproxy

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

const (
	DefaultMaxStreamsPerPeer = 4
	DefaultMaxTotalStreams   = 64
	synRetryInterval         = 250 * time.Millisecond
	upstreamDialTimeout      = 8 * time.Second
)

type streamKey struct {
	peer types.PublicKey
	id   uint64
}

type pendingDial struct {
	readyCh chan error
	stream  *Stream
}

type serverDial struct {
	cancel context.CancelFunc
	reply  func(Frame) // protected by Manager.mu until the stream takes ownership
}

type Options struct {
	SendFrame       func(peer types.PublicKey, raw []byte)
	AllowServerPeer func(peer types.PublicKey) bool
	DialUpstream    func(ctx context.Context) (net.Conn, error)
	MaxPerPeer      int
	MaxTotal        int
}

// Manager multiplexes reliable control-plane proxy streams over authenticated
// AckTier peer frames. Server-side relays strictly dial their own configured
// control server via DialUpstream (never a client-supplied target).
type Manager struct {
	sendFrame   func(types.PublicKey, []byte)
	allowServer func(types.PublicKey) bool
	dialUp      func(context.Context) (net.Conn, error)
	maxPerPeer  int
	maxTotal    int

	mu          sync.Mutex
	closed      bool
	streams     map[streamKey]*Stream
	serverCount map[types.PublicKey]int
	serverTotal int
	serverKeys  map[streamKey]*serverDial
	pending     map[streamKey]*pendingDial
}

func NewManager(opts Options) *Manager {
	maxPer := opts.MaxPerPeer
	if maxPer <= 0 {
		maxPer = DefaultMaxStreamsPerPeer
	}
	maxTot := opts.MaxTotal
	if maxTot <= 0 {
		maxTot = DefaultMaxTotalStreams
	}
	return &Manager{
		sendFrame:   opts.SendFrame,
		allowServer: opts.AllowServerPeer,
		dialUp:      opts.DialUpstream,
		maxPerPeer:  maxPer,
		maxTotal:    maxTot,
		streams:     make(map[streamKey]*Stream),
		serverCount: make(map[types.PublicKey]int),
		serverKeys:  make(map[streamKey]*serverDial),
		pending:     make(map[streamKey]*pendingDial),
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

func (m *Manager) send(peer types.PublicKey, f Frame) {
	if m.sendFrame != nil {
		m.sendFrame(peer, f.Marshal())
	}
}

// Dial opens a reliable control-proxy stream through peer to peer's active control server.
func (m *Manager) Dial(ctx context.Context, peer types.PublicKey) (net.Conn, error) {
	if peer.IsZero() {
		return nil, errors.New("ctrlproxy: empty relay peer")
	}
	id := randomStreamID()
	key := streamKey{peer: peer, id: id}
	pd := &pendingDial{readyCh: make(chan error, 1)}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, net.ErrClosed
	}
	for m.streams[key] != nil || m.pending[key] != nil {
		id = randomStreamID()
		key.id = id
	}
	m.pending[key] = pd
	m.mu.Unlock()

	syn := Frame{Kind: KindSYN, StreamID: id, Window: maxWindow}
	m.send(peer, syn)

	ticker := time.NewTicker(synRetryInterval)
	defer ticker.Stop()

	for {
		select {
		case err := <-pd.readyCh:
			if err != nil {
				return nil, err
			}
			return pd.stream, nil
		case <-ctx.Done():
			m.mu.Lock()
			if m.pending[key] == pd {
				delete(m.pending, key)
			}
			s := pd.stream
			m.mu.Unlock()
			if s != nil {
				_ = s.Close()
			} else {
				m.send(peer, Frame{Kind: KindRST, StreamID: id})
			}
			return nil, ctx.Err()
		case <-ticker.C:
			m.send(peer, syn)
		}
	}
}

// HandleFrame dispatches an authenticated inbound ctrlproxy frame from peer.
func (m *Manager) HandleFrame(peer types.PublicKey, raw []byte) bool {
	return m.HandleFrameVia(peer, raw, nil, false)
}

// HandleFrameVia binds the observed reply path to this stream only. Locally
// initiated streams keep their own path selection unless the peer pins a return.
func (m *Manager) HandleFrameVia(peer types.PublicKey, raw []byte, reply func(Frame), strict bool) bool {
	f, ok := Parse(raw)
	if !ok || f.StreamID == 0 {
		return false
	}
	key := streamKey{peer: peer, id: f.StreamID}
	if reply == nil {
		reply = func(f Frame) { m.send(peer, f) }
	}

	switch f.Kind {
	case KindSYN:
		m.handleSYN(key, reply)
		return true
	case KindSYNACK:
		m.handleSYNACK(key, reply, strict)
		return true
	case KindBusy:
		m.handleBusy(key, f.Payload, reply)
		return true
	case KindRST:
		m.mu.Lock()
		if pd := m.pending[key]; pd != nil {
			delete(m.pending, key)
			m.mu.Unlock()
			pd.readyCh <- errors.New("ctrlproxy: relay refused control tunnel")
			return true
		}
		s := m.streams[key]
		if s == nil {
			m.releaseServerSlotLocked(key)
		}
		m.mu.Unlock()
		if s != nil {
			s.handleFrame(f)
		}
		return true
	default:
		m.mu.Lock()
		s := m.streams[key]
		if s != nil {
			if m.serverKeys[key] != nil || strict {
				s.reply.Store(&reply)
			} else {
				s.reply.Store(nil)
			}
		}
		m.mu.Unlock()
		if s == nil {
			if f.Kind == KindDATA || f.Kind == KindFIN {
				reply(Frame{Kind: KindRST, StreamID: f.StreamID})
			}
			return true
		}
		s.handleFrame(f)
		return true
	}
}

// A reboot can strand server slots when the old port will never answer a FIN.
// Only the initiating peer knows which streams it has actually lost. Leave a
// dial pending for its normal SYN retry if it can release any such slots.
func (m *Manager) handleBusy(key streamKey, occupied []byte, reply func(Frame)) {
	m.mu.Lock()
	pd := m.pending[key]
	if pd == nil {
		m.mu.Unlock()
		return // delayed response to a completed or cancelled dial
	}
	var missing []uint64
	if len(occupied)%8 == 0 {
		for len(occupied) != 0 {
			id := binary.BigEndian.Uint64(occupied)
			k := streamKey{key.peer, id}
			if id != 0 && m.streams[k] == nil && m.pending[k] == nil && m.serverKeys[k] == nil {
				missing = append(missing, id)
			}
			occupied = occupied[8:]
		}
	}
	if len(missing) == 0 {
		delete(m.pending, key)
	}
	m.mu.Unlock()
	if len(missing) == 0 {
		pd.readyCh <- errors.New("ctrlproxy: relay stream limit reached")
		return
	}
	for _, id := range missing {
		reply(Frame{Kind: KindRST, StreamID: id})
	}
}

func (m *Manager) handleSYNACK(key streamKey, reply func(Frame), strict bool) {
	m.mu.Lock()
	pd := m.pending[key]
	if pd == nil || m.closed {
		unknown := m.streams[key] == nil
		m.mu.Unlock()
		if unknown {
			reply(Frame{Kind: KindRST, StreamID: key.id})
		}
		return
	}
	delete(m.pending, key)
	s := newStream(key.id, "local", key.peer.ShortString(), func(f Frame) { m.send(key.peer, f) }, func() {
		m.removeStream(key)
	})
	if strict {
		s.reply.Store(&reply)
	}
	m.streams[key] = s
	pd.stream = s
	m.mu.Unlock()
	pd.readyCh <- nil
}

func (m *Manager) handleSYN(key streamKey, reply func(Frame)) {
	if m.allowServer == nil || m.dialUp == nil || !m.allowServer(key.peer) {
		reply(Frame{Kind: KindRST, StreamID: key.id})
		return
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		reply(Frame{Kind: KindRST, StreamID: key.id})
		return
	}
	if s := m.streams[key]; s != nil {
		// Idempotent re-ACK for retransmitted SYN over lossy UDP.
		if m.serverKeys[key] != nil {
			s.reply.Store(&reply)
		}
		m.mu.Unlock()
		reply(Frame{Kind: KindSYNACK, StreamID: key.id, Window: maxWindow})
		return
	}
	if slot := m.serverKeys[key]; slot != nil {
		// Upstream dial already in flight for this stream ID.
		slot.reply = reply
		m.mu.Unlock()
		return
	}
	if m.serverCount[key.peer] >= m.maxPerPeer || m.serverTotal >= m.maxTotal {
		busy := Frame{Kind: KindBusy, StreamID: key.id}
		for k := range m.serverKeys {
			if k.peer == key.peer {
				busy.Payload = binary.BigEndian.AppendUint64(busy.Payload, k.id)
				if len(busy.Payload)+8 > MaxPayload {
					break
				}
			}
		}
		m.mu.Unlock()
		reply(busy)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), upstreamDialTimeout)
	slot := &serverDial{cancel: cancel, reply: reply}
	m.serverKeys[key] = slot
	m.serverCount[key.peer]++
	m.serverTotal++
	m.mu.Unlock()

	go m.acceptServerStream(ctx, key, slot)
}

func (m *Manager) acceptServerStream(ctx context.Context, key streamKey, slot *serverDial) {
	up, err := m.dialUp(ctx)
	slot.cancel()
	m.mu.Lock()
	if m.serverKeys[key] != slot {
		m.mu.Unlock()
		if up != nil {
			_ = up.Close()
		}
		return
	}
	reply := slot.reply
	slot.reply = nil
	if err != nil || m.closed {
		m.releaseServerSlotLocked(key)
		m.mu.Unlock()
		if up != nil {
			_ = up.Close()
		}
		reply(Frame{Kind: KindRST, StreamID: key.id})
		return
	}
	s := newStream(key.id, "relay", key.peer.ShortString(), reply, func() {
		m.removeStream(key)
		_ = up.Close()
	})
	m.streams[key] = s
	m.mu.Unlock()

	s.sendFn(Frame{Kind: KindSYNACK, StreamID: key.id, Window: maxWindow})

	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(up, s)
		if tc, ok := up.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		} else {
			_ = up.Close()
		}
		close(done)
	}()
	_, _ = io.Copy(s, up)
	_ = s.Close()
	<-done
	_ = up.Close()
}

func (m *Manager) releaseServerSlotLocked(key streamKey) {
	if slot := m.serverKeys[key]; slot != nil {
		slot.cancel()
		delete(m.serverKeys, key)
		m.serverTotal--
		if m.serverCount[key.peer] <= 1 {
			delete(m.serverCount, key.peer)
		} else {
			m.serverCount[key.peer]--
		}
	}
}

func (m *Manager) removeStream(key streamKey) {
	m.mu.Lock()
	delete(m.streams, key)
	m.releaseServerSlotLocked(key)
	m.mu.Unlock()
}

func (m *Manager) RemovePeer(peer types.PublicKey) {
	var streams []*Stream
	var pending []*pendingDial

	m.mu.Lock()
	for k, s := range m.streams {
		if k.peer == peer {
			streams = append(streams, s)
		}
	}
	for k, pd := range m.pending {
		if k.peer == peer {
			delete(m.pending, k)
			pending = append(pending, pd)
		}
	}
	for k := range m.serverKeys {
		if k.peer == peer && m.streams[k] == nil {
			m.releaseServerSlotLocked(k)
		}
	}
	m.mu.Unlock()

	for _, pd := range pending {
		pd.readyCh <- errors.New("ctrlproxy: peer removed")
	}
	for _, s := range streams {
		s.sendFn(Frame{Kind: KindRST, StreamID: s.id})
		s.abort(net.ErrClosed)
	}
}

func (m *Manager) Reset() {
	var streams []*Stream
	var pending []*pendingDial

	m.mu.Lock()
	for _, s := range m.streams {
		streams = append(streams, s)
	}
	for k, pd := range m.pending {
		delete(m.pending, k)
		pending = append(pending, pd)
	}
	for k := range m.serverKeys {
		m.releaseServerSlotLocked(k)
	}
	m.mu.Unlock()

	for _, pd := range pending {
		pd.readyCh <- net.ErrClosed
	}
	for _, s := range streams {
		s.abort(net.ErrClosed)
	}
}

func (m *Manager) Close() {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	m.Reset()
}
