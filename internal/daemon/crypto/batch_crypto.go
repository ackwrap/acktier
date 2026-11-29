package crypto

import (
	"encoding/binary"
	"fmt"
	"runtime"
	"sync"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	cryptoBatchParallelMin = 24
	maxCryptoWorkers       = 4
)

var (
	cryptoPoolOnce sync.Once
	cryptoJobCh    chan func()
	cryptoWorkers  int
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
		cryptoJobCh = make(chan func(), helpers*4)
		for range helpers {
			go func() {
				for fn := range cryptoJobCh {
					fn()
				}
			}()
		}
	})
}

// SealPacketBatchInto encrypts a batch of IP packets for one peer into caller-owned
// dsts buffers. For batches >= 16 packets on multi-core hosts, AES-256-GCM sealing
// runs in parallel across workers while preserving strictly monotonic counters and
// exact packet ordering.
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

	sealRange := func(start, end int) {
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
			protocol.WriteHeader(hdr, protocol.PacketData, 0)
			copy(hdr[4:12], localPub[:8])
			binary.BigEndian.PutUint64(hdr[12:20], counter)
			binary.BigEndian.PutUint64(nonce[4:], counter)
			sealed := ac.txAEAD.Seal(dst[protocol.DataHeaderSize:protocol.DataHeaderSize], nonce[:], plain, hdr[4:])
			out[i] = dst[:protocol.DataHeaderSize+len(sealed)]
		}
	}

	initCryptoWorkers()
	if count < cryptoBatchParallelMin || cryptoWorkers <= 1 {
		sealRange(0, count)
		return count, nil
	}

	chunks := min(count/8, cryptoWorkers)
	if chunks <= 1 {
		sealRange(0, count)
		return count, nil
	}
	step := (count + chunks - 1) / chunks
	var wg sync.WaitGroup
	for c := 1; c < chunks; c++ {
		s := c * step
		if s >= count {
			break
		}
		e := min(s+step, count)
		wg.Add(1)
		start, end := s, e
		select {
		case cryptoJobCh <- func() {
			sealRange(start, end)
			wg.Done()
		}:
		default:
			wg.Done()
			sealRange(start, end)
		}
	}
	sealRange(0, min(step, count))
	wg.Wait()
	return count, nil
}

type batchOpenMeta struct {
	ac      *activeCipher
	counter uint64
}

// OpenPacketBatchInto authenticates and decrypts a batch of PacketData frames
// directly into dsts. For batches >= 16 frames, stateless AES-256-GCM Open runs
// in parallel across workers, followed by a sequential anti-replay pass in exact
// arrival order (zero lock contention on replayWindow, identical replay semantics).
func (m *Manager) OpenPacketBatchInto(wirePkts [][]byte, dsts [][]byte, outPeers []types.PublicKey, outPlain [][]byte, outErrs []error) {
	count := len(wirePkts)
	if count == 0 {
		return
	}
	var metaBuf [128]batchOpenMeta
	var meta []batchOpenMeta
	if count <= len(metaBuf) {
		meta = metaBuf[:count]
	} else {
		meta = make([]batchOpenMeta, count)
	}

	openRange := func(start, end int) {
		nonce := borrowDataNonce(0)
		defer dataNonces.Put(nonce)
		var lastPrefix [8]byte
		var lastPE *peerEntry
		var lastAC *activeCipher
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

	initCryptoWorkers()
	if count < cryptoBatchParallelMin || cryptoWorkers <= 1 {
		openRange(0, count)
	} else {
		chunks := min(count/8, cryptoWorkers)
		if chunks <= 1 {
			openRange(0, count)
		} else {
			step := (count + chunks - 1) / chunks
			var wg sync.WaitGroup
			for c := 1; c < chunks; c++ {
				s := c * step
				if s >= count {
					break
				}
				e := min(s+step, count)
				wg.Add(1)
				start, end := s, e
				select {
				case cryptoJobCh <- func() {
					openRange(start, end)
					wg.Done()
				}:
				default:
					wg.Done()
					openRange(start, end)
				}
			}
			openRange(0, min(step, count))
			wg.Wait()
		}
	}

	// Ordered anti-replay pass on caller goroutine: zero replay-window contention
	// and guaranteed detection of duplicate counters within the same batch.
	for i := range count {
		if outErrs[i] != nil || meta[i].ac == nil {
			continue
		}
		if !meta[i].ac.replay.checkAndAccept(meta[i].counter) {
			outPeers[i] = types.PublicKey{}
			outPlain[i] = nil
			outErrs[i] = ErrReplayPacket
		}
	}
}
