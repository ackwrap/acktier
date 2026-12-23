package exitstream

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
	DefaultMaxWindow = 4 << 20 // 4 MiB per stream (~250 Mbps single-stream BDP at 157 ms RTT)
	ackEveryBytes    = 32 << 10
	windowUpdateStep = 128 << 10
	lowWindowMark    = 256 << 10
	delayedAckWait   = 5 * time.Millisecond

	initialRTO        = 1200 * time.Millisecond
	minAdaptiveRTO    = 500 * time.Millisecond
	maxRTO            = 4000 * time.Millisecond
	fastRetransCool   = 250 * time.Millisecond
	maxUnackedAge     = 45 * time.Second
	retransmitTick    = 100 * time.Millisecond
	windowProbeWait   = 500 * time.Millisecond
	prioritySeqCutoff = 32 << 10

	FlagConfirmed byte = 1 << 0
)

type streamAddr struct{ label string }

func (a streamAddr) Network() string { return "acktier-exitstream" }
func (a streamAddr) String() string  { return a.label }

type txSegment struct {
	seq           uint32
	data          []byte
	fin           bool
	sacked        bool
	sackRun       int // consecutive SACKed segments starting here
	retransmitted bool
	firstAt       time.Time
	sentAt        time.Time
	lastFastAt    time.Time
	rto           time.Duration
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
	meta        FlowMeta
	local       net.Addr
	remote      net.Addr
	maxWindow   uint32
	sched       *peerScheduler
	out         streamOutQueue
	defaultSend BatchSender
	replySend   atomic.Pointer[BatchSender]
	onClosed    func()

	mu            sync.Mutex
	openPayload   []byte
	openStartedAt time.Time
	openSentAt    time.Time
	openRTO       time.Duration
	peerConfirmed bool

	txUna       uint32
	txNext      uint32
	txWLSeq     uint32
	txWLAck     uint32
	txSegs      []txSegment
	txHead      int
	txSacked    int
	txSackEnd   uint32
	peerWindow  uint32
	srtt        time.Duration
	rttvar      time.Duration
	lastProbeAt time.Time

	rxNext        uint32
	rxChunks      [][]byte
	rxHeadOff     int
	rxReadyBytes  int
	rxOOO         []rxSegment // Disjoint, in sequence order.
	rxOOOBytes    int
	rxFinSet      bool
	rxFinSeq      uint32
	remoteEOF     bool
	lastAckSeq    uint32
	lastAdvWindow uint32
	ackTimer      *time.Timer
	ackArmed      bool
	oooSinceAck   int

	localClosed bool
	readClosed  bool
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

func newStream(id uint64, meta FlowMeta, local, remote string, maxWin uint32, sched *peerScheduler, defaultSend BatchSender, openPayload []byte, confirmed bool, onClosed func()) *Stream {
	if maxWin == 0 {
		maxWin = DefaultMaxWindow
	}
	now := time.Now()
	s := &Stream{
		id:            id,
		meta:          meta,
		local:         streamAddr{label: local},
		remote:        streamAddr{label: remote},
		maxWindow:     maxWin,
		sched:         sched,
		out:           streamOutQueue{id: id},
		defaultSend:   defaultSend,
		onClosed:      onClosed,
		openPayload:   openPayload,
		openStartedAt: now,
		openSentAt:    now,
		openRTO:       initialRTO,
		peerConfirmed: confirmed,
		txUna:         1,
		txNext:        1,
		peerWindow:    maxWin,
		rxNext:        1,
		lastAckSeq:    1,
		lastAdvWindow: maxWin,
		rxWake:        make(chan struct{}, 1),
		txWake:        make(chan struct{}, 1),
		stopCh:        make(chan struct{}),
	}
	go s.retransmitLoop()
	return s
}

func (s *Stream) activeSender() BatchSender {
	if p := s.replySend.Load(); p != nil && p.Send != nil {
		return *p
	}
	return s.defaultSend
}

func (s *Stream) enqueueFrames(frames ...[]byte) {
	s.enqueueFramesPrio(false, frames...)
}

func (s *Stream) enqueueFramesPrio(priority bool, frames ...[]byte) {
	if len(frames) == 0 {
		return
	}
	sender := s.activeSender()
	if s.sched != nil {
		s.sched.enqueue(&s.out, sender, priority, frames...)
		return
	}
	if sender.Send != nil {
		sender.Send(frames)
	}
}

func (s *Stream) currentRTOLocked() time.Duration {
	if s.srtt <= 0 {
		return initialRTO
	}
	rto := s.srtt + max(100*time.Millisecond, 4*s.rttvar)
	return min(max(rto, minAdaptiveRTO), maxRTO)
}

func (s *Stream) observeRTTLocked(sample time.Duration) {
	if sample <= 0 {
		return
	}
	if s.srtt == 0 {
		s.srtt = sample
		s.rttvar = sample / 2
		return
	}
	diff := s.srtt - sample
	if diff < 0 {
		diff = -diff
	}
	s.rttvar = (3*s.rttvar + diff) / 4
	s.srtt = (7*s.srtt + sample) / 8
}

func notifyStreamChan(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (s *Stream) flagsLocked() byte {
	if s.peerConfirmed {
		return FlagConfirmed
	}
	return 0
}

func (s *Stream) availWindowLocked() uint32 {
	used := s.rxReadyBytes + s.rxOOOBytes
	if used >= int(s.maxWindow) {
		return 0
	}
	return s.maxWindow - uint32(used)
}

func (s *Stream) ackSeqLocked() uint32 {
	if s.remoteEOF {
		return s.rxFinSeq + 1
	}
	return s.rxNext
}

func (s *Stream) sackBlocksLocked() []SACKBlock {
	if len(s.rxOOO) == 0 {
		return nil
	}
	var blocks []SACKBlock
	// A drain always consumes an entire contiguous run. Its two boundaries
	// suffice to advertise the range, regardless of how many packets it holds.
	for rest := s.rxOOO; len(rest) > 0 && len(blocks) < MaxSACKBlocks; {
		n := rest[0].run
		blocks = append(blocks, SACKBlock{Start: rest[0].seq, End: rest[n-1].end()})
		rest = rest[n:]
	}
	return blocks
}

func (s *Stream) buildAckFrameLocked(withSACK bool) []byte {
	win := s.availWindowLocked()
	ack := s.ackSeqLocked()
	s.lastAckSeq = ack
	s.lastAdvWindow = win
	if s.ackTimer != nil {
		s.ackTimer.Stop()
	}
	s.ackArmed = false
	s.oooSinceAck = 0
	var payload []byte
	if withSACK && len(s.rxOOO) > 0 {
		payload = EncodeSACKBlocks(s.sackBlocksLocked())
	}
	return Frame{
		Kind:     KindAck,
		Flags:    s.flagsLocked(),
		StreamID: s.id,
		Ack:      ack,
		Window:   win,
		Payload:  payload,
	}.Marshal()
}

func (s *Stream) armDelayedAckLocked() {
	if s.ackArmed || s.closed {
		return
	}
	s.ackArmed = true
	if s.ackTimer == nil {
		s.ackTimer = time.AfterFunc(delayedAckWait, s.flushDelayedAck)
	} else {
		s.ackTimer.Reset(delayedAckWait)
	}
}

func (s *Stream) flushDelayedAck() {
	s.mu.Lock()
	s.ackArmed = false
	if s.closed || s.ackSeqLocked() == s.lastAckSeq && s.oooSinceAck == 0 {
		s.mu.Unlock()
		return
	}
	raw := s.buildAckFrameLocked(true)
	s.mu.Unlock()
	s.enqueueFramesPrio(true, raw)
}

func (s *Stream) marshalSegLocked(seg txSegment) []byte {
	kind := KindData
	if seg.fin {
		kind = KindFin
	}
	win := s.availWindowLocked()
	ack := s.ackSeqLocked()
	s.lastAckSeq = ack
	s.lastAdvWindow = win
	return Frame{
		Kind:     kind,
		Flags:    s.flagsLocked(),
		StreamID: s.id,
		Seq:      seg.seq,
		Ack:      ack,
		Window:   win,
		Payload:  seg.data,
	}.Marshal()
}

func (s *Stream) activeTxSegsLocked() []txSegment {
	return s.txSegs[s.txHead:]
}

func (s *Stream) advanceTxAckLocked(ack uint32, sacks []SACKBlock, now time.Time) (fastRetrans [][]byte, newlyAckedData int, rttSample time.Duration) {
	if ack != 0 && seqAfter(ack, s.txUna) && !seqAfter(ack, s.txNext) {
		s.txUna = ack
		for s.txHead < len(s.txSegs) {
			seg := &s.txSegs[s.txHead]
			if seqAfter(seg.endSeq(), s.txUna) {
				break
			}
			if seg.sacked {
				s.txSacked--
			}
			newlyAckedData += len(seg.data)
			if !seg.retransmitted && !seg.firstAt.IsZero() {
				rttSample = now.Sub(seg.firstAt)
				s.observeRTTLocked(rttSample)
			}
			s.txSegs[s.txHead] = txSegment{}
			s.txHead++
		}
		if s.txHead >= len(s.txSegs) {
			s.txSegs = s.txSegs[:0]
			s.txHead = 0
		} else if s.txHead >= 128 && s.txHead*2 >= len(s.txSegs) {
			n := copy(s.txSegs, s.txSegs[s.txHead:])
			clear(s.txSegs[n:])
			s.txSegs = s.txSegs[:n]
			s.txHead = 0
		}
	}
	if len(sacks) == 0 || s.txHead >= len(s.txSegs) {
		return nil, newlyAckedData, rttSample
	}
	active := s.txSegs[s.txHead:]
	for _, block := range sacks {
		s.markSACKLocked(active, block)
	}
	if s.txSacked < 3 {
		return nil, newlyAckedData, rttSample
	}
	for i := 0; i < len(active); {
		seg := &active[i]
		if !seqBefore(seg.endSeq(), s.txSackEnd) {
			break
		}
		if seg.sacked {
			i += max(1, seg.sackRun)
			continue
		}
		i++
		if now.Sub(seg.lastFastAt) >= fastRetransCool {
			seg.retransmitted = true
			seg.lastFastAt = now
			seg.sentAt = now
			fastRetrans = append(fastRetrans, s.marshalSegLocked(*seg))
			if len(fastRetrans) >= 16 {
				break
			}
		}
	}
	return fastRetrans, newlyAckedData, rttSample
}

func (s *Stream) retransmitLoop() {
	ticker := time.NewTicker(retransmitTick)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case now := <-ticker.C:
			var toSend [][]byte
			var fail, finish bool
			s.mu.Lock()
			if s.closed {
				s.mu.Unlock()
				return
			}
			if !s.peerConfirmed && len(s.openPayload) > 0 {
				if now.Sub(s.openStartedAt) >= maxUnackedAge {
					fail = true
				} else if now.Sub(s.openSentAt) >= s.openRTO {
					s.openSentAt = now
					s.openRTO = min(s.openRTO*2, maxRTO)
					toSend = append(toSend, Frame{
						Kind:     KindOpen,
						StreamID: s.id,
						Window:   s.availWindowLocked(),
						Payload:  s.openPayload,
					}.Marshal())
				}
			}
			active := s.activeTxSegsLocked()
			if !fail && s.readClosed && s.localClosed && len(active) == 0 && s.peerConfirmed {
				finish = true
			} else if !fail {
				for i := range active {
					seg := &active[i]
					if now.Sub(seg.firstAt) >= maxUnackedAge {
						fail = true
						break
					}
					if seg.sacked {
						continue
					}
					if now.Sub(seg.sentAt) >= seg.rto {
						seg.retransmitted = true
						seg.sentAt = now
						seg.rto = min(seg.rto*2, maxRTO)
						toSend = append(toSend, s.marshalSegLocked(*seg))
						if len(toSend) >= 32 {
							break
						}
					}
				}
				if !fail && len(active) == 0 && s.peerWindow == 0 && now.Sub(s.lastProbeAt) >= windowProbeWait {
					s.lastProbeAt = now
					toSend = append(toSend, Frame{
						Kind:     KindData,
						Flags:    s.flagsLocked(),
						StreamID: s.id,
						Seq:      s.txNext,
						Ack:      s.ackSeqLocked(),
						Window:   s.availWindowLocked(),
					}.Marshal())
				}
			}
			s.mu.Unlock()

			if fail {
				s.abortWithRST(errors.New("exitstream: stream timed out"), true)
				return
			}
			if finish {
				s.finalize()
				return
			}
			if len(toSend) > 0 {
				s.enqueueFrames(toSend...)
			}
		}
	}
}

func (s *Stream) handleFrame(f Frame) {
	var outFrames [][]byte
	now := time.Now()

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	if f.Kind == KindRst {
		s.mu.Unlock()
		s.abortWithRST(io.ErrUnexpectedEOF, false)
		return
	}

	s.peerConfirmed = true
	s.openPayload = nil

	var (
		newlyAcked int
		rttSample  time.Duration
	)
	if f.Kind == KindOpenAck || f.Kind == KindAck || f.Kind == KindData || f.Kind == KindFin {
		var sacks []SACKBlock
		if f.Kind == KindAck && len(f.Payload) > 0 {
			sacks = DecodeSACKBlocks(f.Payload)
		}
		prevUna := s.txUna
		var fast [][]byte
		fast, newlyAcked, rttSample = s.advanceTxAckLocked(f.Ack, sacks, now)
		if len(fast) > 0 {
			outFrames = append(outFrames, fast...)
		}
		// Only accept window updates from non-stale ACK numbers so reordered ACKs
		// never overwrite a newer window advertisement with an older one.
		if seqAfter(s.txUna, prevUna) || (f.Ack == s.txUna && (!seqBefore(f.Seq, s.txWLSeq) || f.Window > s.peerWindow)) {
			s.peerWindow = f.Window
			s.txWLSeq = f.Seq
			s.txWLAck = f.Ack
		}
		notifyStreamChan(s.txWake)
		if s.readClosed && s.localClosed && len(s.activeTxSegsLocked()) == 0 && (f.Kind == KindAck || f.Kind == KindOpenAck) && s.remoteEOF {
			s.mu.Unlock()
			if newlyAcked > 0 && s.sched != nil {
				s.sched.releaseInFlight(s.id, newlyAcked, rttSample, now)
			}
			if len(outFrames) > 0 {
				s.enqueueFramesPrio(true, outFrames...)
			}
			s.finalize()
			return
		}
	}

	switch f.Kind {
	case KindData:
		if len(f.Payload) == 0 {
			// Zero-length window probe: reply immediately with current window.
			outFrames = append(outFrames, s.buildAckFrameLocked(true))
			break
		}
		if s.remoteEOF {
			break
		}
		if s.readClosed {
			s.mu.Unlock()
			if len(outFrames) > 0 {
				s.enqueueFrames(outFrames...)
			}
			s.abortWithRST(net.ErrClosed, true)
			return
		}
		seq := f.Seq
		data := f.Payload
		immediateAck := false
		if seqBefore(seq, s.rxNext) {
			immediateAck = true
			overlap := s.rxNext - seq
			if int(overlap) >= len(data) {
				data = nil
			} else {
				data = data[overlap:]
				seq = s.rxNext
			}
		}
		// Keep the right edge relative to the application's read position.
		// Disjoint OOO segments within this span leave room for every gap.
		span := s.maxWindow - uint32(s.rxReadyBytes)
		if len(data) > 0 && uint64(seq-s.rxNext)+uint64(len(data)) <= uint64(span) {
			if seq == s.rxNext {
				s.rxChunks = append(s.rxChunks, data)
				s.rxReadyBytes += len(data)
				s.rxNext += uint32(len(data))
				s.drainOOOLocked()
				notifyStreamChan(s.rxWake)
				if len(s.rxOOO) > 0 || s.remoteEOF {
					immediateAck = true
				}
			} else {
				// Report a new gap immediately. For a contiguous train behind
				// it, report the third segment for fast retransmit, then
				// coalesce SACKs with a bounded delay.
				n := len(s.rxOOO)
				contiguous := n > 0 && s.rxOOO[n-1].end() == seq
				s.storeOOOLocked(seq, data)
				s.oooSinceAck++
				immediateAck = !contiguous || len(s.rxOOO) == 3 || s.oooSinceAck >= 8
			}
		} else {
			immediateAck = true
		}
		if immediateAck || s.rxNext-s.lastAckSeq >= ackEveryBytes {
			outFrames = append(outFrames, s.buildAckFrameLocked(true))
		} else {
			s.armDelayedAckLocked()
		}

	case KindFin:
		if !s.rxFinSet {
			s.rxFinSet = true
			s.rxFinSeq = f.Seq
		}
		if s.rxNext == s.rxFinSeq {
			s.remoteEOF = true
			notifyStreamChan(s.rxWake)
		}
		outFrames = append(outFrames, s.buildAckFrameLocked(true))
	}

	done := s.readClosed && s.localClosed && s.remoteEOF && len(s.activeTxSegsLocked()) == 0
	s.mu.Unlock()

	if newlyAcked > 0 && s.sched != nil {
		s.sched.releaseInFlight(s.id, newlyAcked, rttSample, now)
	}
	if len(outFrames) > 0 {
		s.enqueueFramesPrio(true, outFrames...)
	}
	if done {
		s.finalize()
	}
}

func (s *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		s.mu.Lock()
		if s.rxReadyBytes > 0 {
			copied := 0
			for copied < len(p) && len(s.rxChunks) > 0 {
				head := s.rxChunks[0][s.rxHeadOff:]
				n := copy(p[copied:], head)
				copied += n
				s.rxHeadOff += n
				s.rxReadyBytes -= n
				if s.rxHeadOff >= len(s.rxChunks[0]) {
					s.rxChunks[0] = nil
					s.rxChunks = s.rxChunks[1:]
					s.rxHeadOff = 0
				}
			}
			if len(s.rxChunks) == 0 {
				s.rxChunks = nil
				s.rxHeadOff = 0
			}
			avail := s.availWindowLocked()
			sendWinUpdate := !s.closed && avail > s.lastAdvWindow && (avail-s.lastAdvWindow >= windowUpdateStep ||
				(s.lastAdvWindow < lowWindowMark && avail >= lowWindowMark))
			var ackRaw []byte
			if sendWinUpdate {
				ackRaw = s.buildAckFrameLocked(true)
			}
			s.mu.Unlock()
			if len(ackRaw) > 0 {
				s.enqueueFramesPrio(true, ackRaw)
			}
			return copied, nil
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
		if s.closed {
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
	if len(p) == 0 {
		return 0, nil
	}
	written := 0
	const maxChunkPerTurn = schedulerMaxBatch * MaxPayload
	for len(p) > 0 {
		s.mu.Lock()
		if s.resetErr != nil {
			err := s.resetErr
			s.mu.Unlock()
			return written, err
		}
		if s.closed || s.localClosed {
			s.mu.Unlock()
			return written, net.ErrClosed
		}
		if !s.writeDeadline.IsZero() && !time.Now().Before(s.writeDeadline) {
			s.mu.Unlock()
			return written, os.ErrDeadlineExceeded
		}
		inFlight := s.txNext - s.txUna
		if inFlight >= s.peerWindow {
			s.mu.Unlock()
			select {
			case <-s.txWake:
			case <-s.stopCh:
			}
			continue
		}

		availWin := int(s.peerWindow - inFlight)
		want := min(len(p), availWin, maxChunkPerTurn)
		takeTotal := want
		if s.sched != nil {
			var waitCh <-chan struct{}
			takeTotal, waitCh = s.sched.reserveInFlight(s.id, want)
			if takeTotal == 0 {
				s.mu.Unlock()
				select {
				case <-waitCh:
				case <-s.txWake:
					s.sched.cancelWait(waitCh)
				case <-s.stopCh:
					s.sched.cancelWait(waitCh)
				}
				continue
			}
		}
		chunk := p[:takeTotal]
		p = p[takeTotal:]
		written += takeTotal

		now := time.Now()
		rto := s.currentRTOLocked()
		prio := s.txNext <= prioritySeqCutoff
		nFrames := (len(chunk) + MaxPayload - 1) / MaxPayload
		out := make([][]byte, 0, nFrames)
		for len(chunk) > 0 {
			n := min(len(chunk), MaxPayload)
			part := make([]byte, n)
			copy(part, chunk[:n])
			chunk = chunk[n:]

			seg := txSegment{
				seq:     s.txNext,
				data:    part,
				firstAt: now,
				sentAt:  now,
				rto:     rto,
			}
			s.txNext += uint32(n)
			s.txSegs = append(s.txSegs, seg)
			out = append(out, s.marshalSegLocked(seg))
		}
		s.mu.Unlock()

		s.enqueueFramesPrio(prio, out...)
	}
	return written, nil
}

// CloseWrite sends an ordered FIN while keeping the receive half open until
// the remote peer finishes sending.
func (s *Stream) CloseWrite() error {
	s.mu.Lock()
	if s.closed || s.localClosed {
		s.mu.Unlock()
		return nil
	}
	if s.resetErr != nil {
		err := s.resetErr
		s.mu.Unlock()
		return err
	}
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
	finRaw := s.marshalSegLocked(seg)
	notifyStreamChan(s.txWake)
	s.mu.Unlock()

	if s.sched != nil {
		s.sched.markWriteClosed(s.id)
	}
	s.enqueueFramesPrio(true, finRaw)
	return nil
}

func (s *Stream) Close() error {
	s.mu.Lock()
	if s.closed || s.readClosed {
		s.mu.Unlock()
		return nil
	}
	alreadySentFin := s.localClosed
	hasUnread := s.rxReadyBytes > 0 || len(s.rxOOO) > 0
	// Abandoning unread data or force-closing after CloseWrite before remoteEOF
	// mirrors POSIX TCP close(): abort immediately with RST so the exit node stops
	// downloading from the remote server right away.
	if (!s.remoteEOF && hasUnread) || (alreadySentFin && !s.remoteEOF) {
		s.mu.Unlock()
		s.abortWithRST(net.ErrClosed, true)
		return nil
	}
	s.readClosed = true
	cleanEOF := alreadySentFin && s.remoteEOF && len(s.activeTxSegsLocked()) == 0
	if !alreadySentFin {
		s.localClosed = true
	}
	var outRaw []byte
	if !alreadySentFin && s.resetErr == nil {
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
		outRaw = s.marshalSegLocked(seg)
	}
	if s.resetErr == nil && !s.remoteEOF {
		s.resetErr = net.ErrClosed
	}
	notifyStreamChan(s.rxWake)
	notifyStreamChan(s.txWake)
	s.mu.Unlock()

	if len(outRaw) > 0 {
		s.enqueueFramesPrio(true, outRaw)
	}
	if cleanEOF {
		s.finalize()
	}
	return nil
}

// Abort immediately tears down the stream and sends KindRst to the peer.
func (s *Stream) Abort(err error) {
	if err == nil {
		err = net.ErrClosed
	}
	s.abortWithRST(err, true)
}

func (s *Stream) abortWithRST(err error, sendRST bool) {
	s.finish(err, sendRST)
}

func (s *Stream) finalize() {
	s.finish(nil, false)
}

func (s *Stream) finish(cause error, sendRST bool) {
	var terminal queuedFrame
	var drain bool
	s.once.Do(func() {
		s.mu.Lock()
		s.closed = true
		if sendRST {
			terminal = queuedFrame{Frame{Kind: KindRst, Flags: s.flagsLocked(), StreamID: s.id}.Marshal(), s.activeSender()}
		} else if cause == nil && s.remoteEOF {
			// Finalization can race the ordinary ACK waiting in the drainer.
			terminal = queuedFrame{s.buildAckFrameLocked(false), s.activeSender()}
		}
		if s.resetErr == nil {
			s.resetErr = cause
		}
		if s.resetErr == nil {
			s.resetErr = net.ErrClosed
		}
		if s.ackTimer != nil {
			s.ackTimer.Stop()
		}
		if s.readTimer != nil {
			s.readTimer.Stop()
		}
		if s.writeTimer != nil {
			s.writeTimer.Stop()
		}
		clear(s.rxChunks)
		s.rxChunks = nil
		s.rxReadyBytes = 0
		s.rxOOO = nil
		s.rxOOOBytes = 0
		clear(s.txSegs)
		s.txSegs = nil
		s.txHead = 0
		s.openPayload = nil
		if s.sched != nil {
			drain = s.sched.finish(&s.out, terminal)
		}
		s.mu.Unlock()

		close(s.stopCh)
		notifyStreamChan(s.rxWake)
		notifyStreamChan(s.txWake)
		if s.onClosed != nil {
			s.onClosed()
		}
	})
	// Send callbacks can synchronously deliver a peer response to this stream.
	if drain {
		go s.sched.drain()
	} else if s.sched == nil && terminal.sender.Send != nil {
		terminal.sender.Send([][]byte{terminal.raw})
	}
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
	}
	if !t.IsZero() {
		d := time.Until(t)
		if d <= 0 {
			notifyStreamChan(s.rxWake)
		} else {
			s.readTimer = time.AfterFunc(d, func() { notifyStreamChan(s.rxWake) })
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
	}
	if !t.IsZero() {
		d := time.Until(t)
		if d <= 0 {
			notifyStreamChan(s.txWake)
		} else {
			s.writeTimer = time.AfterFunc(d, func() { notifyStreamChan(s.txWake) })
		}
	}
	return nil
}
