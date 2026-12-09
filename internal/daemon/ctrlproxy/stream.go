package ctrlproxy

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxWindow       = 65535
	initialRTO      = 150 * time.Millisecond
	maxRTO          = 2 * time.Second
	maxUnackedAge   = 30 * time.Second
	retransmitTick  = 60 * time.Millisecond
	windowProbeWait = 500 * time.Millisecond
)

type proxyAddr struct{ label string }

func (a proxyAddr) Network() string { return "acktier-ctrlproxy" }
func (a proxyAddr) String() string  { return a.label }

type txSegment struct {
	seq     uint32
	data    []byte
	fin     bool
	firstAt time.Time
	sentAt  time.Time
	rto     time.Duration
}

func (g txSegment) endSeq() uint32 {
	n := uint32(len(g.data))
	if g.fin {
		n++
	}
	return g.seq + n
}

func seqBefore(a, b uint32) bool { return int32(a-b) < 0 }
func seqAfter(a, b uint32) bool  { return int32(a-b) > 0 }

type Stream struct {
	id          uint64
	local       net.Addr
	remote      net.Addr
	sendDefault func(Frame)
	reply       atomic.Pointer[func(Frame)]
	onClosed    func()

	mu          sync.Mutex
	txUna       uint32
	txNext      uint32
	txSegs      []txSegment
	peerWindow  uint32
	lastProbeAt time.Time

	rxNext    uint32
	rxReady   []byte
	rxOOO     map[uint32][]byte
	rxOOOBuf  int
	rxFinSet  bool
	rxFinSeq  uint32
	remoteEOF bool

	localClosed bool
	closed      bool
	resetErr    error

	readDeadline  time.Time
	writeDeadline time.Time
	readTimer     *time.Timer
	writeTimer    *time.Timer

	rxWake chan struct{}
	txWake chan struct{}
	stopCh chan struct{}
	once   sync.Once
}

func newStream(id uint64, local, remote string, sendFn func(Frame), onClosed func()) *Stream {
	s := &Stream{
		id:          id,
		local:       proxyAddr{label: local},
		remote:      proxyAddr{label: remote},
		sendDefault: sendFn,
		onClosed:    onClosed,
		txUna:       1,
		txNext:      1,
		peerWindow:  maxWindow,
		rxNext:      1,
		rxOOO:       make(map[uint32][]byte),
		rxWake:      make(chan struct{}, 1),
		txWake:      make(chan struct{}, 1),
		stopCh:      make(chan struct{}),
	}
	go s.retransmitLoop()
	return s
}

func (s *Stream) sendFn(f Frame) {
	if reply := s.reply.Load(); reply != nil {
		(*reply)(f)
		return
	}
	s.sendDefault(f)
}

func notifyChan(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (s *Stream) availWindowLocked() uint16 {
	used := len(s.rxReady) + s.rxOOOBuf
	if used >= maxWindow {
		return 0
	}
	return uint16(maxWindow - used)
}

func (s *Stream) ackFrameLocked() Frame {
	ack := s.rxNext
	if s.remoteEOF {
		ack = s.rxFinSeq + 1
	}
	return Frame{
		Kind:     KindACK,
		StreamID: s.id,
		Ack:      ack,
		Window:   s.availWindowLocked(),
	}
}

func (s *Stream) retransmitLoop() {
	ticker := time.NewTicker(retransmitTick)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case now := <-ticker.C:
			var toSend []Frame
			var fail bool
			var finish bool
			s.mu.Lock()
			if s.closed {
				s.mu.Unlock()
				return
			}
			if s.localClosed && len(s.txSegs) == 0 {
				finish = true
			} else {
				for i := range s.txSegs {
					seg := &s.txSegs[i]
					if now.Sub(seg.firstAt) >= maxUnackedAge {
						fail = true
						break
					}
					if now.Sub(seg.sentAt) >= seg.rto {
						seg.sentAt = now
						seg.rto = min(seg.rto*2, maxRTO)
						toSend = append(toSend, s.frameForSegLocked(*seg))
					}
				}
				if !fail && len(s.txSegs) == 0 && s.peerWindow == 0 && now.Sub(s.lastProbeAt) >= windowProbeWait {
					s.lastProbeAt = now
					// Empty DATA consumes no sequence space and elicits an ACK
					// with the receiver's current window, even if an update was lost.
					probe := s.ackFrameLocked()
					probe.Kind, probe.Seq = KindDATA, s.txNext
					toSend = append(toSend, probe)
				}
			}
			s.mu.Unlock()
			if fail {
				s.abort(errors.New("ctrlproxy: stream timed out"))
				s.sendFn(Frame{Kind: KindRST, StreamID: s.id})
				return
			}
			if finish {
				s.finalize()
				return
			}
			for _, f := range toSend {
				s.sendFn(f)
			}
		}
	}
}

func (s *Stream) frameForSegLocked(seg txSegment) Frame {
	kind := KindDATA
	if seg.fin {
		kind = KindFIN
	}
	ack := s.rxNext
	if s.remoteEOF {
		ack = s.rxFinSeq + 1
	}
	return Frame{
		Kind:     kind,
		StreamID: s.id,
		Seq:      seg.seq,
		Ack:      ack,
		Window:   s.availWindowLocked(),
		Payload:  seg.data,
	}
}

func (s *Stream) handleFrame(f Frame) {
	var ackNeeded bool
	var ackFrame Frame

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	if f.Kind == KindRST {
		s.mu.Unlock()
		s.abort(io.ErrUnexpectedEOF)
		return
	}

	// Process piggybacked or explicit ACK + window update.
	if f.Kind == KindACK || f.Kind == KindDATA || f.Kind == KindFIN {
		if f.Ack != 0 && seqAfter(f.Ack, s.txUna) && !seqAfter(f.Ack, s.txNext) {
			s.txUna = f.Ack
			keep := s.txSegs[:0]
			for _, seg := range s.txSegs {
				if seqAfter(seg.endSeq(), s.txUna) {
					keep = append(keep, seg)
				}
			}
			s.txSegs = keep
		}
		s.peerWindow = uint32(f.Window)
		notifyChan(s.txWake)
		if s.localClosed && len(s.txSegs) == 0 {
			s.mu.Unlock()
			s.finalize()
			return
		}
	}

	switch f.Kind {
	case KindDATA:
		ackNeeded = true
		if len(f.Payload) > 0 && !s.remoteEOF {
			seq := f.Seq
			data := f.Payload
			if seqBefore(seq, s.rxNext) {
				overlap := s.rxNext - seq
				if int(overlap) >= len(data) {
					data = nil
				} else {
					data = data[overlap:]
					seq = s.rxNext
				}
			}
			if len(data) > 0 && !seqAfter(seq+uint32(len(data)), s.rxNext+maxWindow) {
				if seq == s.rxNext {
					s.rxReady = append(s.rxReady, data...)
					s.rxNext += uint32(len(data))
					s.drainOOOLocked()
					notifyChan(s.rxWake)
				} else if s.rxOOOBuf+len(data) <= maxWindow {
					if prev, ok := s.rxOOO[seq]; !ok || len(data) > len(prev) {
						s.rxOOOBuf += len(data) - len(prev)
						s.rxOOO[seq] = data
					}
				}
			}
		}
	case KindFIN:
		ackNeeded = true
		if !s.rxFinSet {
			s.rxFinSet = true
			s.rxFinSeq = f.Seq
		}
		if s.rxNext == s.rxFinSeq {
			s.remoteEOF = true
			notifyChan(s.rxWake)
		}
	}

	if ackNeeded {
		ackFrame = s.ackFrameLocked()
	}
	s.mu.Unlock()

	if ackNeeded {
		s.sendFn(ackFrame)
	}
}

func (s *Stream) drainOOOLocked() {
	for {
		chunk, ok := s.rxOOO[s.rxNext]
		if !ok {
			break
		}
		delete(s.rxOOO, s.rxNext)
		s.rxOOOBuf -= len(chunk)
		s.rxReady = append(s.rxReady, chunk...)
		s.rxNext += uint32(len(chunk))
	}
	if s.rxFinSet && s.rxNext == s.rxFinSeq {
		s.remoteEOF = true
	}
}

func (s *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		s.mu.Lock()
		if len(s.rxReady) > 0 {
			wasZero := s.availWindowLocked() == 0
			n := copy(p, s.rxReady)
			if n == len(s.rxReady) {
				s.rxReady = s.rxReady[:0]
			} else {
				s.rxReady = append(s.rxReady[:0], s.rxReady[n:]...)
			}
			updateWindow := wasZero && !s.closed
			ack := s.ackFrameLocked()
			s.mu.Unlock()
			if updateWindow {
				s.sendFn(ack)
			}
			return n, nil
		}
		if s.remoteEOF {
			s.mu.Unlock()
			return 0, io.EOF
		}
		if s.resetErr != nil {
			err := s.resetErr
			s.mu.Unlock()
			return 0, err
		}
		if s.localClosed || s.closed {
			s.mu.Unlock()
			return 0, net.ErrClosed
		}
		if !s.readDeadline.IsZero() && !time.Now().Before(s.readDeadline) {
			s.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		s.mu.Unlock()

		select {
		case <-s.rxWake:
		case <-s.stopCh:
		}
	}
}

func (s *Stream) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		var outFrame Frame
		var sendNow bool

		s.mu.Lock()
		if s.resetErr != nil {
			err := s.resetErr
			s.mu.Unlock()
			return written, err
		}
		if s.localClosed || s.closed {
			s.mu.Unlock()
			return written, net.ErrClosed
		}
		if !s.writeDeadline.IsZero() && !time.Now().Before(s.writeDeadline) {
			s.mu.Unlock()
			return written, os.ErrDeadlineExceeded
		}
		inFlight := s.txNext - s.txUna
		if s.peerWindow > inFlight {
			avail := int(s.peerWindow - inFlight)
			chunkLen := min(len(p), min(MaxPayload, avail))
			chunk := make([]byte, chunkLen)
			copy(chunk, p[:chunkLen])
			now := time.Now()
			seg := txSegment{
				seq:     s.txNext,
				data:    chunk,
				firstAt: now,
				sentAt:  now,
				rto:     initialRTO,
			}
			s.txNext += uint32(chunkLen)
			s.txSegs = append(s.txSegs, seg)
			outFrame = s.frameForSegLocked(seg)
			sendNow = true
			p = p[chunkLen:]
			written += chunkLen
		}
		s.mu.Unlock()

		if sendNow {
			s.sendFn(outFrame)
			continue
		}
		select {
		case <-s.txWake:
		case <-s.stopCh:
		}
	}
	return written, nil
}

func (s *Stream) Close() error {
	var finFrame Frame
	var sendFin bool
	s.mu.Lock()
	if !s.localClosed && !s.closed {
		s.localClosed = true
		now := time.Now()
		seg := txSegment{
			seq:     s.txNext,
			fin:     true,
			firstAt: now,
			sentAt:  now,
			rto:     initialRTO,
		}
		s.txNext++
		s.txSegs = append(s.txSegs, seg)
		finFrame = s.frameForSegLocked(seg)
		sendFin = true
		notifyChan(s.rxWake)
		notifyChan(s.txWake)
	}
	s.mu.Unlock()
	if sendFin {
		s.sendFn(finFrame)
	}
	return nil
}

func (s *Stream) abort(err error) {
	s.mu.Lock()
	if s.resetErr == nil {
		s.resetErr = err
	}
	s.mu.Unlock()
	s.finalize()
}

func (s *Stream) finalize() {
	s.once.Do(func() {
		s.mu.Lock()
		s.closed = true
		if s.readTimer != nil {
			s.readTimer.Stop()
			s.readTimer = nil
		}
		if s.writeTimer != nil {
			s.writeTimer.Stop()
			s.writeTimer = nil
		}
		s.mu.Unlock()
		close(s.stopCh)
		notifyChan(s.rxWake)
		notifyChan(s.txWake)
		if s.onClosed != nil {
			s.onClosed()
		}
	})
}

func (s *Stream) LocalAddr() net.Addr  { return s.local }
func (s *Stream) RemoteAddr() net.Addr { return s.remote }

func (s *Stream) SetDeadline(t time.Time) error {
	_ = s.SetReadDeadline(t)
	return s.SetWriteDeadline(t)
}

func (s *Stream) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.readDeadline = t
	if s.readTimer != nil {
		s.readTimer.Stop()
		s.readTimer = nil
	}
	if !t.IsZero() && !s.closed {
		d := time.Until(t)
		if d <= 0 {
			notifyChan(s.rxWake)
		} else {
			s.readTimer = time.AfterFunc(d, func() { notifyChan(s.rxWake) })
		}
	}
	return nil
}

func (s *Stream) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writeDeadline = t
	if s.writeTimer != nil {
		s.writeTimer.Stop()
		s.writeTimer = nil
	}
	if !t.IsZero() && !s.closed {
		d := time.Until(t)
		if d <= 0 {
			notifyChan(s.txWake)
		} else {
			s.writeTimer = time.AfterFunc(d, func() { notifyChan(s.txWake) })
		}
	}
	return nil
}
