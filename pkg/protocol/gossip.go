package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sync"
	"time"
)

const (
	// PacketPolicyDigest advertises the sender's current signed policy version
	// and SHA-256 digest in a single compact frame.
	PacketPolicyDigest PacketType = 0x1C
	// PacketPolicySnapshot delivers a chunked (UDP) or single-chunk (stream)
	// signed OwnerAuthorization payload for decentralized gossip sync.
	PacketPolicySnapshot PacketType = 0x1D

	PolicyDigestPacketSize   = HeaderMinSize + 32 + 8 + 32 // 76 bytes
	PolicySnapshotHeaderSize = HeaderMinSize + 32 + 8 + 2 + 2

	// MaxPolicyChunkPayload bounds UDP chunk payloads to stay comfortably under
	// conservative IPv4/IPv6 path MTUs without IP fragmentation.
	MaxPolicyChunkPayload = 900
	// MaxPolicySnapshotBytes bounds total reassembled policy snapshot size to
	// prevent memory exhaustion from untrusted senders.
	MaxPolicySnapshotBytes = 256 * 1024
	// MaxPolicySnapshotChunks is the maximum chunk count allowed for a single snapshot.
	MaxPolicySnapshotChunks = (MaxPolicySnapshotBytes + MaxPolicyChunkPayload - 1) / MaxPolicyChunkPayload

	defaultReassemblerMaxEntries = 32
	defaultReassemblerTTL        = 30 * time.Second
)

var (
	ErrInvalidPolicyChunk = errors.New("protocol: invalid policy snapshot chunk")
	ErrPolicyEmptyPayload = errors.New("protocol: policy snapshot payload is empty")
)

// PolicyDigestPacket carries a node's signed policy version and digest.
type PolicyDigestPacket struct {
	SenderKey [32]byte
	Version   uint64
	Digest    [32]byte
}

// PolicySnapshotChunk carries one chunk of a JSON-encoded OwnerAuthorization snapshot.
type PolicySnapshotChunk struct {
	SenderKey  [32]byte
	Version    uint64
	ChunkIndex uint16
	ChunkTotal uint16
	Payload    []byte
}

// EncodePolicyDigest encodes a fixed 76-byte PacketPolicyDigest frame.
// Wire layout: Header(4) + SenderKey(32) + Version(8) + Digest(32)
func EncodePolicyDigest(senderKey [32]byte, version uint64, digest [32]byte) []byte {
	out := make([]byte, PolicyDigestPacketSize)
	WriteHeader(out, PacketPolicyDigest, 0)
	copy(out[4:36], senderKey[:])
	binary.BigEndian.PutUint64(out[36:44], version)
	copy(out[44:76], digest[:])
	return out
}

// DecodePolicyDigest decodes and validates a PacketPolicyDigest frame.
func DecodePolicyDigest(pkt []byte) (PolicyDigestPacket, error) {
	var out PolicyDigestPacket
	pType, _, body, err := ParseHeader(pkt)
	if err != nil {
		return out, err
	}
	if pType != PacketPolicyDigest || len(body) != 32+8+32 {
		return out, ErrShortPacket
	}
	copy(out.SenderKey[:], body[0:32])
	out.Version = binary.BigEndian.Uint64(body[32:40])
	copy(out.Digest[:], body[40:72])
	return out, nil
}

// EncodePolicySnapshotChunks splits payload into one or more PacketPolicySnapshot frames.
// When maxChunkPayload <= 0, MaxPolicyChunkPayload (900 bytes) is used for UDP safety.
// Callers on stream transports may pass a larger maxChunkPayload (up to MaxFrameSize-PolicySnapshotHeaderSize)
// for single-chunk delivery when payload fits in one frame.
func EncodePolicySnapshotChunks(senderKey [32]byte, version uint64, payload []byte, maxChunkPayload int) ([][]byte, error) {
	if len(payload) == 0 {
		return nil, ErrPolicyEmptyPayload
	}
	if len(payload) > MaxPolicySnapshotBytes {
		return nil, ErrFrameTooLarge
	}
	if maxChunkPayload <= 0 {
		maxChunkPayload = MaxPolicyChunkPayload
	}
	maxSingleStream := MaxFrameSize - PolicySnapshotHeaderSize
	if maxChunkPayload > maxSingleStream {
		maxChunkPayload = maxSingleStream
	}
	if len(payload) > maxChunkPayload && maxChunkPayload > MaxPolicyChunkPayload {
		maxChunkPayload = MaxPolicyChunkPayload
	}

	total := (len(payload) + maxChunkPayload - 1) / maxChunkPayload
	if total > MaxPolicySnapshotChunks || total > 0xFFFF {
		return nil, ErrFrameTooLarge
	}

	frames := make([][]byte, 0, total)
	for i := 0; i < total; i++ {
		start := i * maxChunkPayload
		end := start + maxChunkPayload
		if end > len(payload) {
			end = len(payload)
		}
		chunk := payload[start:end]
		frame := make([]byte, PolicySnapshotHeaderSize+len(chunk))
		WriteHeader(frame, PacketPolicySnapshot, 0)
		copy(frame[4:36], senderKey[:])
		binary.BigEndian.PutUint64(frame[36:44], version)
		binary.BigEndian.PutUint16(frame[44:46], uint16(i))
		binary.BigEndian.PutUint16(frame[46:48], uint16(total))
		copy(frame[48:], chunk)
		frames = append(frames, frame)
	}
	return frames, nil
}

// DecodePolicySnapshotChunk decodes and validates one PacketPolicySnapshot frame.
func DecodePolicySnapshotChunk(pkt []byte) (PolicySnapshotChunk, error) {
	var out PolicySnapshotChunk
	pType, _, body, err := ParseHeader(pkt)
	if err != nil {
		return out, err
	}
	if pType != PacketPolicySnapshot || len(body) <= 32+8+2+2 {
		return out, ErrShortPacket
	}
	copy(out.SenderKey[:], body[0:32])
	out.Version = binary.BigEndian.Uint64(body[32:40])
	out.ChunkIndex = binary.BigEndian.Uint16(body[40:42])
	out.ChunkTotal = binary.BigEndian.Uint16(body[42:44])
	payload := body[44:]

	if out.ChunkTotal == 0 || out.ChunkIndex >= out.ChunkTotal {
		return PolicySnapshotChunk{}, ErrInvalidPolicyChunk
	}
	if out.ChunkTotal > MaxPolicySnapshotChunks {
		return PolicySnapshotChunk{}, ErrFrameTooLarge
	}
	if out.ChunkTotal > 1 && len(payload) > MaxPolicyChunkPayload {
		return PolicySnapshotChunk{}, ErrFrameTooLarge
	}
	if len(payload) > MaxPolicySnapshotBytes {
		return PolicySnapshotChunk{}, ErrFrameTooLarge
	}
	out.Payload = bytes.Clone(payload)
	return out, nil
}

type snapshotAssemblyKey struct {
	senderKey  [32]byte
	version    uint64
	chunkTotal uint16
}

type snapshotAssembly struct {
	chunks     [][]byte
	received   int
	totalBytes int
	updatedAt  time.Time
}

// SnapshotReassembler reassembles chunked PacketPolicySnapshot messages with
// bounded memory, bounded concurrent entries, and automatic TTL expiry.
type SnapshotReassembler struct {
	mu         sync.Mutex
	maxEntries int
	maxBytes   int
	ttl        time.Duration
	entries    map[snapshotAssemblyKey]*snapshotAssembly
}

// NewSnapshotReassembler returns a bounded, thread-safe SnapshotReassembler.
func NewSnapshotReassembler(maxEntries int, ttl time.Duration) *SnapshotReassembler {
	if maxEntries <= 0 {
		maxEntries = defaultReassemblerMaxEntries
	}
	if ttl <= 0 {
		ttl = defaultReassemblerTTL
	}
	return &SnapshotReassembler{
		maxEntries: maxEntries,
		maxBytes:   MaxPolicySnapshotBytes,
		ttl:        ttl,
		entries:    make(map[snapshotAssemblyKey]*snapshotAssembly),
	}
}

// Add inserts one decoded chunk. When all chunks for a (sender, version, total)
// snapshot have arrived, it returns the reassembled payload and complete=true.
func (r *SnapshotReassembler) Add(chunk PolicySnapshotChunk, now time.Time) ([]byte, bool, error) {
	if chunk.ChunkTotal == 0 || chunk.ChunkIndex >= chunk.ChunkTotal || len(chunk.Payload) == 0 {
		return nil, false, ErrInvalidPolicyChunk
	}
	if chunk.ChunkTotal > MaxPolicySnapshotChunks {
		return nil, false, ErrFrameTooLarge
	}
	if chunk.ChunkTotal > 1 && len(chunk.Payload) > MaxPolicyChunkPayload {
		return nil, false, ErrFrameTooLarge
	}
	if len(chunk.Payload) > r.maxBytes {
		return nil, false, ErrFrameTooLarge
	}
	if chunk.ChunkTotal == 1 {
		return bytes.Clone(chunk.Payload), true, nil
	}
	if now.IsZero() {
		now = time.Now()
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	r.evictExpiredLocked(now)

	key := snapshotAssemblyKey{
		senderKey:  chunk.SenderKey,
		version:    chunk.Version,
		chunkTotal: chunk.ChunkTotal,
	}
	entry, ok := r.entries[key]
	if !ok {
		if len(r.entries) >= r.maxEntries {
			r.evictOldestLocked()
		}
		entry = &snapshotAssembly{
			chunks:    make([][]byte, chunk.ChunkTotal),
			updatedAt: now,
		}
		r.entries[key] = entry
	}
	entry.updatedAt = now

	if entry.chunks[chunk.ChunkIndex] != nil {
		// Duplicate chunk delivery over UDP; keep original without inflating byte count.
		return nil, false, nil
	}
	if entry.totalBytes+len(chunk.Payload) > r.maxBytes {
		delete(r.entries, key)
		return nil, false, ErrFrameTooLarge
	}

	entry.chunks[chunk.ChunkIndex] = bytes.Clone(chunk.Payload)
	entry.received++
	entry.totalBytes += len(chunk.Payload)

	if entry.received < int(chunk.ChunkTotal) {
		return nil, false, nil
	}

	out := make([]byte, 0, entry.totalBytes)
	for _, part := range entry.chunks {
		out = append(out, part...)
	}
	delete(r.entries, key)
	return out, true, nil
}

// Reset discards all in-progress snapshot assemblies.
func (r *SnapshotReassembler) Reset() {
	r.mu.Lock()
	clear(r.entries)
	r.mu.Unlock()
}

func (r *SnapshotReassembler) evictExpiredLocked(now time.Time) {
	for k, e := range r.entries {
		if now.Sub(e.updatedAt) > r.ttl {
			delete(r.entries, k)
		}
	}
}

func (r *SnapshotReassembler) evictOldestLocked() {
	var oldestKey snapshotAssemblyKey
	var oldestAt time.Time
	first := true
	for k, e := range r.entries {
		if first || e.updatedAt.Before(oldestAt) {
			oldestKey = k
			oldestAt = e.updatedAt
			first = false
		}
	}
	if !first {
		delete(r.entries, oldestKey)
	}
}
