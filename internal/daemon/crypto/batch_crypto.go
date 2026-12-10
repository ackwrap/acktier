package crypto

import (
	"encoding/binary"
	"fmt"
	"runtime"
	"sync"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	cryptoBatchParallelMin = 24
	maxCryptoWorkers       = 4
)

type cryptoJobKind byte

const (
	cryptoJobSeal cryptoJobKind = iota
	cryptoJobOpen
)

type cryptoJob struct {
	kind  cryptoJobKind
	seal  *sealBatchState
	open  *openBatchState
	start int
	end   int
}

type sealBatchState struct {
	ac          *activeCipher
	localPub    types.PublicKey
	baseCounter uint64
	plainPkts   [][]byte
	dsts        [][]byte
	out         [][]byte
	wg          sync.WaitGroup
}

type openBatchState struct {
	mgr      *Manager
	wirePkts [][]byte
	dsts     [][]byte
	outPeers []types.PublicKey
	outPlain [][]byte
	outErrs  []error
	meta     [128]batchOpenMeta
	metaUsed []batchOpenMeta
	wg       sync.WaitGroup
}

var (
	cryptoPoolOnce sync.Once
	cryptoJobCh    chan cryptoJob
	cryptoWorkers  int

	sealBatchPool = sync.Pool{
		New: func() any { return new(sealBatchState) },
	}
	openBatchPool = sync.Pool{
		New: func() any { return new(openBatchState) },
	}
)

func initCryptoWorkers() {
	cryptoPoolOnce.Do(func() {
		n := min(runtime.GOMAXPROCS(0), maxCryptoWorkers)
		if n <= 1 {
			cryptoWorkers = 1
			return
		}
		cryptoWorkers = n
		helpers := n - 1
		cryptoJobCh = make(chan cryptoJob, helpers*4)
		for range helpers {
			go func() {
				for job := range cryptoJobCh {
					switch job.kind {
					case cryptoJobSeal:
						sealPacketRange(job.seal.ac, job.seal.localPub, job.seal.baseCounter, job.seal.plainPkts, job.seal.dsts, job.seal.out, job.start, job.end)
						job.seal.wg.Done()
					case cryptoJobOpen:
						openPacketRange(job.open, job.start, job.end)
						job.open.wg.Done()
					}
				}
			}()
		}
	})
}

func sealPacketRange(ac *activeCipher, localPub types.PublicKey, baseCounter uint64, plainPkts, dsts, out [][]byte, start, end int) {
	sec := time.Now().Unix()
	nonce := borrowDataNonce(0)
	defer dataNonces.Put(nonce)
	for i := start; i < end; i++ {
		counter := baseCounter + uint64(i)
		plain := plainPkts[i]
		dst := dsts[i]
		need := protocol.DataHeaderSize + len(plain) + 16
		if cap(dst) < need {
			dst = make([]byte, need)
		}
		hdr := dst[:protocol.DataHeaderSize]
		protocol.WriteHeader(hdr, protocol.PacketData, ac.flowHints.FlagsAt(plain, sec))
		copy(hdr[4:12], localPub[:8])
		binary.BigEndian.PutUint64(hdr[12:20], counter)
		binary.BigEndian.PutUint64(nonce[4:], counter)
		sealed := ac.txAEAD.Seal(dst[protocol.DataHeaderSize:protocol.DataHeaderSize], nonce[:], plain, hdr[4:])
		out[i] = dst[:protocol.DataHeaderSize+len(sealed)]
	}
}

// SealPacketBatchInto encrypts a batch of IP packets for one peer into caller-owned
// dsts buffers. For batches >= cryptoBatchParallelMin on multi-core hosts,
// AES-256-GCM sealing runs in parallel across workers while preserving strictly
// monotonic counters and exact packet ordering.
func (m *Manager) SealPacketBatchInto(peerPub types.PublicKey, plainPkts [][]byte, dsts [][]byte, out [][]byte) (int, error) {
	count := len(plainPkts)
	if count == 0 {
		return 0, nil
	}
	if len(dsts) < count || len(out) < count {
		return 0, protocol.ErrShortPacket
	}
	m.mu.RLock()
	pe := m.peers[peerPub]
	m.mu.RUnlock()
	if pe == nil {
		return 0, ErrUnknownPeer
	}
	pe.mu.RLock()
	ac := pe.active
	pe.mu.RUnlock()
	if ac == nil {
		return 0, ErrNoActiveSession
	}

	endCounter := ac.txCounter.Add(uint64(count))
	if endCounter >= (1<<62) || endCounter < uint64(count) {
		return 0, ErrNoActiveSession
	}
	baseCounter := endCounter - uint64(count) + 1
	localPub := m.localPub

	initCryptoWorkers()
	if count < cryptoBatchParallelMin || cryptoWorkers <= 1 {
		sealPacketRange(ac, localPub, baseCounter, plainPkts, dsts, out, 0, count)
		return count, nil
	}

	chunks := min(count/8, cryptoWorkers)
	if chunks <= 1 {
		sealPacketRange(ac, localPub, baseCounter, plainPkts, dsts, out, 0, count)
		return count, nil
	}

	st := sealBatchPool.Get().(*sealBatchState)
	st.ac = ac
	st.localPub = localPub
	st.baseCounter = baseCounter
	st.plainPkts = plainPkts
	st.dsts = dsts
	st.out = out

	step := (count + chunks - 1) / chunks
	for c := 1; c < chunks; c++ {
		s := c * step
		if s >= count {
			break
		}
		e := min(s+step, count)
		st.wg.Add(1)
		select {
		case cryptoJobCh <- cryptoJob{kind: cryptoJobSeal, seal: st, start: s, end: e}:
		default:
			st.wg.Done()
			sealPacketRange(ac, localPub, baseCounter, plainPkts, dsts, out, s, e)
		}
	}
	sealPacketRange(ac, localPub, baseCounter, plainPkts, dsts, out, 0, min(step, count))
	st.wg.Wait()

	st.ac = nil
	st.plainPkts = nil
	st.dsts = nil
	st.out = nil
	sealBatchPool.Put(st)
	return count, nil
}

type batchOpenMeta struct {
	ac      *activeCipher
	counter uint64
}

func openPacketRange(st *openBatchState, start, end int) {
	nonce := borrowDataNonce(0)
	defer dataNonces.Put(nonce)
	var lastPrefix [8]byte
	var lastPE *peerEntry
	var lastAC *activeCipher
	m := st.mgr
	wirePkts := st.wirePkts
	dsts := st.dsts
	outPeers := st.outPeers
	outPlain := st.outPlain
	outErrs := st.outErrs
	meta := st.metaUsed
	for i := start; i < end; i++ {
		wire := wirePkts[i]
		prefix, counter, ct, err := protocol.DecodeDataPacket(wire)
		if err != nil {
			outPeers[i], outPlain[i], outErrs[i] = types.PublicKey{}, nil, err
			continue
		}
		if counter == 0 || len(ct) < 16 {
			outPeers[i], outPlain[i], outErrs[i] = types.PublicKey{}, nil, protocol.ErrShortPacket
			continue
		}
		pe := lastPE
		ac := lastAC
		if pe == nil || prefix != lastPrefix {
			m.mu.RLock()
			pe = m.byPrefix[prefix]
			m.mu.RUnlock()
			if pe == nil {
				outPeers[i], outPlain[i], outErrs[i] = types.PublicKey{}, nil, ErrUnknownPeer
				continue
			}
			pe.mu.RLock()
			ac = pe.active
			pe.mu.RUnlock()
			lastPrefix = prefix
			lastPE = pe
			lastAC = ac
		}
		if ac == nil {
			outPeers[i], outPlain[i], outErrs[i] = pe.peerPub, nil, ErrNoActiveSession
			continue
		}
		binary.BigEndian.PutUint64(nonce[4:], counter)
		plain, err := ac.rxAEAD.Open(dsts[i], nonce[:], ct, wire[4:protocol.DataHeaderSize])
		if err != nil {
			outPeers[i], outPlain[i], outErrs[i] = types.PublicKey{}, nil, fmt.Errorf("crypto: aead open failed: %w", err)
			continue
		}
		outPeers[i] = pe.peerPub
		outPlain[i] = plain
		outErrs[i] = nil
		meta[i] = batchOpenMeta{ac: ac, counter: counter}
	}
}

// OpenPacketBatchInto authenticates and decrypts a batch of PacketData frames
// directly into dsts. For batches >= cryptoBatchParallelMin frames, stateless
// AES-256-GCM Open runs in parallel across workers, followed by a sequential
// anti-replay pass in exact arrival order (zero lock contention on replayWindow,
// identical replay semantics).
func (m *Manager) OpenPacketBatchInto(wirePkts [][]byte, dsts [][]byte, outPeers []types.PublicKey, outPlain [][]byte, outErrs []error) {
	count := len(wirePkts)
	if count == 0 {
		return
	}

	st := openBatchPool.Get().(*openBatchState)
	st.mgr = m
	st.wirePkts = wirePkts
	st.dsts = dsts
	st.outPeers = outPeers
	st.outPlain = outPlain
	st.outErrs = outErrs
	if count <= len(st.meta) {
		st.metaUsed = st.meta[:count]
	} else {
		st.metaUsed = make([]batchOpenMeta, count)
	}
	clear(st.metaUsed)

	initCryptoWorkers()
	if count < cryptoBatchParallelMin || cryptoWorkers <= 1 {
		openPacketRange(st, 0, count)
	} else {
		chunks := min(count/8, cryptoWorkers)
		if chunks <= 1 {
			openPacketRange(st, 0, count)
		} else {
			step := (count + chunks - 1) / chunks
			for c := 1; c < chunks; c++ {
				s := c * step
				if s >= count {
					break
				}
				e := min(s+step, count)
				st.wg.Add(1)
				select {
				case cryptoJobCh <- cryptoJob{kind: cryptoJobOpen, open: st, start: s, end: e}:
				default:
					st.wg.Done()
					openPacketRange(st, s, e)
				}
			}
			openPacketRange(st, 0, min(step, count))
			st.wg.Wait()
		}
	}

	// Ordered anti-replay pass on caller goroutine: zero replay-window contention
	// and guaranteed detection of duplicate counters within the same batch.
	sec := time.Now().Unix()
	meta := st.metaUsed
	for i := range count {
		if outErrs[i] != nil || meta[i].ac == nil {
			continue
		}
		if !meta[i].ac.replay.checkAndAccept(meta[i].counter) {
			outPeers[i] = types.PublicKey{}
			outPlain[i] = nil
			outErrs[i] = ErrReplayPacket
		} else {
			meta[i].ac.flowHints.ObserveAt(outPlain[i][len(dsts[i]):], wirePkts[i][3], sec)
		}
	}

	clear(meta)
	st.mgr = nil
	st.wirePkts = nil
	st.dsts = nil
	st.outPeers = nil
	st.outPlain = nil
	st.outErrs = nil
	st.metaUsed = nil
	openBatchPool.Put(st)
}
