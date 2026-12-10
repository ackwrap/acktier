package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/fips140"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	handshakeInitLabel = "ACKTIER-HS-INIT-V1"
	handshakeAckLabel  = "ACKTIER-HS-ACK-V1"
	maxClockSkew       = 5 * time.Minute
	maxHandshakeAckAge = 30 * time.Second
	sessionRekeyAge    = 2 * time.Hour
)

var (
	ErrUnknownPeer         = errors.New("crypto: unknown peer public key")
	ErrHandshakeReplay     = errors.New("crypto: stale or replayed handshake")
	ErrConcurrentHandshake = errors.New("crypto: keeping local handshake initiation")
	ErrNoActiveSession     = errors.New("crypto: session not established yet")
	ErrReplayPacket        = errors.New("crypto: replayed or out-of-window packet")
)

const (
	replayWindowBlocks = 512 // power of two; 511 full blocks = 32,704 packets (~42 MiB skew headroom across up to 64 parallel stream lanes)
	replayBlockMask    = replayWindowBlocks - 1
	replayWindowSize   = (replayWindowBlocks - 1) * 64
)

type replayWindow struct {
	mu      sync.Mutex
	highest uint64
	words   [replayWindowBlocks]uint64
}

func (rw *replayWindow) checkAndAccept(counter uint64) bool {
	rw.mu.Lock()
	defer rw.mu.Unlock()

	if counter == 0 {
		return false // counter starts at 1
	}
	mask := uint64(1) << (counter & 63)
	if counter > rw.highest {
		curBlock := counter >> 6
		if rw.highest == 0 {
			rw.words[curBlock&replayBlockMask] = mask
			rw.highest = counter
			return true
		}
		prevBlock := rw.highest >> 6
		if diffBlocks := curBlock - prevBlock; diffBlocks >= replayWindowBlocks {
			clear(rw.words[:])
		} else {
			for b := prevBlock + 1; b <= curBlock; b++ {
				rw.words[b&replayBlockMask] = 0
			}
		}
		rw.words[curBlock&replayBlockMask] |= mask
		rw.highest = counter
		return true
	}
	if rw.highest-counter >= replayWindowSize {
		return false
	}
	idx := (counter >> 6) & replayBlockMask
	if rw.words[idx]&mask != 0 {
		return false
	}
	rw.words[idx] |= mask
	return true
}

type activeCipher struct {
	flowHints   *protocol.FlowHints
	txAEAD      cipher.AEAD
	rxAEAD      cipher.AEAD
	txCounter   atomic.Uint64
	replay      replayWindow
	established time.Time
}

type pendingHandshake struct {
	wire      []byte // immutable initiation, for simultaneous opens on asymmetric paths
	modern    bool
	ephPriv   types.PrivateKey
	ephPub    types.PublicKey
	createdAt time.Time
}

type meshRxGMAC struct {
	aead   cipher.AEAD
	salt   [protocol.MeshBindSaltSize]byte
	replay replayWindow
}

type meshGMACScratch struct {
	nonce [12]byte
	tag   [protocol.ControlAuthTagSize]byte
}

type peerEntry struct {
	flowHints       protocol.FlowHints
	negotiatedSuite bool         // authenticated a V2 proof during this authorization
	hsMu            sync.Mutex   // Serializes handshake init/ack state transitions to eliminate race windows
	mu              sync.RWMutex // Guards active cipher, pending handshake pointer, and queued packets
	peerPub         types.PublicKey
	controlMACs     sync.Pool   // keyed to this peer; a nil New means no control key
	txGMAC          cipher.AEAD // directional local->peer AES-256-GMAC, replaced on reauthorization
	txGMACSalt      [protocol.MeshBindSaltSize]byte
	txGMACSeq       atomic.Uint64              // strictly monotonic counter for txGMAC (never wraps)
	rxGMAC          atomic.Pointer[meshRxGMAC] // directional peer->local AES-256-GMAC keyed with peer's advertised salt
	gmacScratch     sync.Pool                  // *meshGMACScratch for zero-alloc GMAC Seal/Open
	lastInitTs      int64
	lastCoordTs     int64
	lastMeshBindTs  int64
	meshReplay      map[int64]*replayWindow
	pending         *pendingHandshake
	active          *activeCipher
	pendingPkts     []QueuedPacket
}

// QueuedPacket keeps the delivery choice made before a cipher was available.
// The engine rechecks authorization before sending the newly sealed frame.
type QueuedPacket struct {
	Plain      []byte
	SendSealed func([]byte)
}

// Manager manages Noise-style X25519 + HKDF-SHA256 + AEAD E2EE sessions
// and static-key HMAC authentication for control/probe packets with all authorized peers.
type Manager struct {
	preferChaCha bool
	localPriv    types.PrivateKey
	localPub     types.PublicKey

	mu       sync.RWMutex
	peers    map[types.PublicKey]*peerEntry
	byPrefix map[[8]byte]*peerEntry
}

func NewManager(localPriv types.PrivateKey) *Manager {
	return &Manager{
		preferChaCha: !fastAESGCM(),
		localPriv:    localPriv,
		localPub:     localPriv.Public(),
		peers:        make(map[types.PublicKey]*peerEntry),
		byPrefix:     make(map[[8]byte]*peerEntry),
	}
}

func (m *Manager) LocalPublicKey() types.PublicKey {
	return m.localPub
}

// SetAuthorizedPeers synchronizes the allowed peer public keys from the latest NetMap.
// Removed peers have their session keys and pending handshakes destroyed immediately.
func (m *Manager) SetAuthorizedPeers(peerKeys []types.PublicKey) {
	allowed := make(map[types.PublicKey]bool, len(peerKeys))
	for _, k := range peerKeys {
		if !k.IsZero() && k != m.localPub {
			allowed[k] = true
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	for k, pe := range m.peers {
		if !allowed[k] {
			pe.mu.Lock()
			pe.active = nil
			pe.pending = nil
			pe.pendingPkts = nil
			pe.mu.Unlock()
			var pfx [8]byte
			copy(pfx[:], pe.peerPub[:8])
			delete(m.byPrefix, pfx)
			delete(m.peers, k)
		}
	}

	for k := range allowed {
		if _, exists := m.peers[k]; !exists {
			pe := &peerEntry{peerPub: k}
			pe.gmacScratch.New = func() any { return new(meshGMACScratch) }
			if ck, err := derivePeerControlKey(m.localPriv, m.localPub, k); err == nil {
				pe.controlMACs.New = func() any { return newControlMAC(ck) }
			}
			// A new authorization gets a new key, even if the peer comes
			// back with the same identity before either daemon restarts.
			if _, err := rand.Read(pe.txGMACSalt[:]); err != nil {
				panic("acktier/crypto: failed to generate mesh tx salt: " + err.Error())
			}
			if gk, err := deriveDirectionalMeshGMACKey(m.localPriv, m.localPub, k, pe.txGMACSalt); err == nil {
				if gmac, err := newAESGCM(gk); err == nil {
					pe.txGMAC = gmac
				}
			}
			m.peers[k] = pe
			var pfx [8]byte
			copy(pfx[:], k[:8])
			m.byPrefix[pfx] = pe
		}
	}
}

// ResetSessions wipes all active E2EE sessions, pending handshakes, and peer authorizations (e.g. on `acktierd down`).
func (m *Manager) ResetSessions() {
	m.SetAuthorizedPeers(nil)
}

// AcceptPunchCoordTimestamp enforces freshness and anti-replay monotonicity on authenticated PunchCoord messages.
func (m *Manager) AcceptPunchCoordTimestamp(senderPub types.PublicKey, txNano int64) bool {
	msgTime := time.Unix(0, txNano)
	if diff := time.Since(msgTime); diff > 30*time.Second || diff < -30*time.Second {
		return false
	}
	m.mu.RLock()
	pe := m.peers[senderPub]
	m.mu.RUnlock()
	if pe == nil {
		return false
	}
	pe.mu.Lock()
	defer pe.mu.Unlock()
	if txNano <= pe.lastCoordTs {
		return false
	}
	pe.lastCoordTs = txNano
	return true
}

// AcceptMeshHop is called only after the hop MAC has been validated. The
// window accepts reordering within a timestamp bucket without allowing an
// authenticated frame to be forwarded repeatedly.
func (m *Manager) AcceptMeshHop(sender types.PublicKey, second int64, seq uint64) bool {
	const maxSkew = 30 // seconds
	now := time.Now().Unix()
	if second < now-maxSkew || second > now+maxSkew || seq == 0 {
		return false
	}
	m.mu.RLock()
	pe := m.peers[sender]
	m.mu.RUnlock()
	if pe == nil {
		return false
	}
	pe.mu.Lock()
	defer pe.mu.Unlock()
	window := pe.meshReplay[second]
	if window == nil {
		if pe.meshReplay == nil {
			pe.meshReplay = make(map[int64]*replayWindow)
		}
		for ts := range pe.meshReplay {
			if ts < now-maxSkew || ts > now+maxSkew {
				delete(pe.meshReplay, ts)
			}
		}
		window = &replayWindow{}
		pe.meshReplay[second] = window
	}
	return window.checkAndAccept(seq)
}

// HasActiveSession reports whether an active AEAD session exists with peerPub.
func (m *Manager) HasActiveSession(peerPub types.PublicKey) bool {
	m.mu.RLock()
	pe := m.peers[peerPub]
	m.mu.RUnlock()
	if pe == nil {
		return false
	}
	pe.mu.RLock()
	ok := pe.active != nil && time.Since(pe.active.established) < sessionRekeyAge
	pe.mu.RUnlock()
	return ok
}

func (pe *peerEntry) queuePacketLocked(ipPkt []byte, sendSealed func([]byte)) {
	if len(pe.pendingPkts) >= 32 {
		pe.pendingPkts[0] = QueuedPacket{}
		pe.pendingPkts = pe.pendingPkts[1:]
	}
	pe.pendingPkts = append(pe.pendingPkts, QueuedPacket{Plain: bytes.Clone(ipPkt), SendSealed: sendSealed})
}

// InitiateHandshake generates a forward-secret HandshakeInit packet for peerPub.
func (m *Manager) InitiateHandshake(peerPub types.PublicKey) ([]byte, error) {
	return m.initiateHandshake(peerPub, false)
}

// InitiateMissingHandshake leaves a usable session that was installed
// concurrently alone.
func (m *Manager) InitiateMissingHandshake(peerPub types.PublicKey) ([]byte, error) {
	return m.initiateHandshake(peerPub, true)
}

func (m *Manager) initiateHandshake(peerPub types.PublicKey, missingOnly bool) ([]byte, error) {
	m.mu.RLock()
	pe := m.peers[peerPub]
	m.mu.RUnlock()
	if pe == nil {
		return nil, ErrUnknownPeer
	}

	pe.hsMu.Lock()
	defer pe.hsMu.Unlock()

	if missingOnly {
		pe.mu.RLock()
		hasSession := pe.active != nil && time.Since(pe.active.established) < sessionRekeyAge
		pe.mu.RUnlock()
		if hasSession {
			return nil, nil
		}
	}

	ephPriv, err := types.GeneratePrivateKey()
	if err != nil {
		return nil, err
	}
	ephPub := ephPriv.Public()

	ssStatic, err := m.localPriv.SharedSecret(peerPub)
	if err != nil {
		return nil, err
	}
	ssInit, err := ephPriv.SharedSecret(peerPub)
	if err != nil {
		return nil, err
	}

	tsNano := time.Now().UnixNano()
	hk, err := deriveHandshakeInitKey(ssStatic, ssInit, m.localPub, peerPub, ephPub)
	if err != nil {
		return nil, err
	}
	aead, err := newAESGCM(hk)
	if err != nil {
		return nil, err
	}
	var nonce [12]byte
	aad := buildHandshakeAAD(m.localPub, ephPub, tsNano)
	pe.mu.Lock()
	// Unknown legacy peers discard V2. Permit a fresh V1 initiation on a
	// retry; never reinterpret a bad V2 ACK as a V1 ACK.
	modern := pe.negotiatedSuite || pe.pending == nil || !pe.pending.modern || time.Since(pe.pending.createdAt) > maxHandshakeAckAge
	proof := handshakeInitLabel
	if modern {
		proof = offerAES
		if fips140.Enabled() {
			proof = offerAESOnly
		} else if m.preferChaCha {
			proof = offerChaCha
		}
	}
	sealed := aead.Seal(nil, nonce[:], []byte(proof), aad)
	wire := protocol.EncodeHandshakePacket(protocol.PacketHandshakeInit, m.localPub, ephPub, tsNano, sealed)
	pe.pending = &pendingHandshake{
		wire:      bytes.Clone(wire),
		modern:    modern,
		ephPriv:   ephPriv,
		ephPub:    ephPub,
		createdAt: time.Now(),
	}
	pe.mu.Unlock()

	return wire, nil
}

// HandleHandshakeInit normally returns an ACK and queued packets. For an
// authenticated simultaneous open it returns the winning local initiation
// with ErrConcurrentHandshake, so it can travel over a verified return path.
func (m *Manager) HandleHandshakeInit(pkt []byte) (peerPub types.PublicKey, ackPkt []byte, queuedPlain []QueuedPacket, err error) {
	pType, initPub, initEphPub, tsNano, sealed, err := protocol.DecodeHandshakePacket(pkt)
	if err != nil || pType != protocol.PacketHandshakeInit {
		return peerPub, nil, nil, errors.New("crypto: malformed handshake init")
	}

	m.mu.RLock()
	pe := m.peers[initPub]
	m.mu.RUnlock()
	if pe == nil {
		return peerPub, nil, nil, ErrUnknownPeer
	}

	msgTime := time.Unix(0, tsNano)
	if diff := time.Since(msgTime); diff > maxClockSkew || diff < -maxClockSkew {
		return peerPub, nil, nil, ErrHandshakeReplay
	}

	pe.hsMu.Lock()
	defer pe.hsMu.Unlock()

	pe.mu.RLock()
	staleTs := tsNano <= pe.lastInitTs
	pe.mu.RUnlock()
	if staleTs {
		return peerPub, nil, nil, ErrHandshakeReplay
	}

	ssStatic, err := m.localPriv.SharedSecret(initPub)
	if err != nil {
		return peerPub, nil, nil, err
	}
	ssInit, err := m.localPriv.SharedSecret(initEphPub)
	if err != nil {
		return peerPub, nil, nil, err
	}
	hk, err := deriveHandshakeInitKey(ssStatic, ssInit, initPub, m.localPub, initEphPub)
	if err != nil {
		return peerPub, nil, nil, err
	}
	initAEAD, err := newAESGCM(hk)
	if err != nil {
		return peerPub, nil, nil, err
	}
	var zeroNonce [12]byte
	aad := buildHandshakeAAD(initPub, initEphPub, tsNano)
	plain, err := initAEAD.Open(nil, zeroNonce[:], sealed, aad)
	if err != nil {
		return peerPub, nil, nil, errors.New("crypto: handshake init authentication failed")
	}
	suite, err := chooseSessionSuite(string(plain), m.preferChaCha)
	if err != nil {
		return peerPub, nil, nil, err
	}

	// If both peers initiated, keep the attempt of the smaller public key.
	// Consume the authenticated timestamp even when ignoring the initiation,
	// so a duplicate on another path cannot replace the winning session.
	pe.mu.Lock()
	if pe.pending != nil && time.Since(pe.pending.createdAt) <= maxHandshakeAckAge &&
		bytes.Compare(m.localPub[:], initPub[:]) < 0 {
		pe.lastInitTs = tsNano
		winner := bytes.Clone(pe.pending.wire)
		pe.mu.Unlock()
		return initPub, winner, nil, ErrConcurrentHandshake
	}
	pe.mu.Unlock()

	// Generate Responder ephemeral keypair for Forward Secrecy
	respEphPriv, err := types.GeneratePrivateKey()
	if err != nil {
		return peerPub, nil, nil, err
	}
	respEphPub := respEphPriv.Public()

	ssEph, err := respEphPriv.SharedSecret(initEphPub)
	if err != nil {
		return peerPub, nil, nil, err
	}
	ssResp, err := respEphPriv.SharedSecret(initPub)
	if err != nil {
		return peerPub, nil, nil, err
	}

	keyInitToResp, keyRespToInit, ackKey, err := deriveSessionKeys(ssStatic, ssInit, ssEph, ssResp, initPub, m.localPub, initEphPub, respEphPub)
	if err != nil {
		return peerPub, nil, nil, err
	}

	txAEAD, err := sessionAEAD(keyRespToInit, suite)
	if err != nil {
		return peerPub, nil, nil, err
	}
	rxAEAD, err := sessionAEAD(keyInitToResp, suite)
	if err != nil {
		return peerPub, nil, nil, err
	}
	ackAEAD, err := newAESGCM(ackKey)
	if err != nil {
		return peerPub, nil, nil, err
	}

	ackTs := time.Now().UnixNano()
	ackAAD := buildHandshakeAAD(m.localPub, respEphPub, ackTs)
	ackProof := ackAEAD.Seal(nil, zeroNonce[:], []byte(suite), ackAAD)
	ackPkt = protocol.EncodeHandshakePacket(protocol.PacketHandshakeAck, m.localPub, respEphPub, ackTs, ackProof)

	pe.mu.Lock()
	if tsNano <= pe.lastInitTs {
		pe.mu.Unlock()
		return peerPub, nil, nil, ErrHandshakeReplay
	}
	pe.lastInitTs = tsNano
	pe.pending = nil
	pe.negotiatedSuite = suite != handshakeAckLabel
	pe.active = &activeCipher{
		flowHints:   &pe.flowHints,
		txAEAD:      txAEAD,
		rxAEAD:      rxAEAD,
		established: time.Now(),
	}
	queuedPlain = pe.pendingPkts
	pe.pendingPkts = nil
	pe.mu.Unlock()

	return initPub, ackPkt, queuedPlain, nil
}

// HandleHandshakeAck validates HandshakeAck, atomically consumes pending handshake state once,
// installs initiator session keys without ever resetting txCounter on duplicate ACKs, and drains queued packets.
func (m *Manager) HandleHandshakeAck(pkt []byte) (peerPub types.PublicKey, queuedPlain []QueuedPacket, err error) {
	pType, respPub, respEphPub, ackTs, ackProof, err := protocol.DecodeHandshakePacket(pkt)
	if err != nil || pType != protocol.PacketHandshakeAck {
		return peerPub, nil, errors.New("crypto: malformed handshake ack")
	}

	msgTime := time.Unix(0, ackTs)
	if diff := time.Since(msgTime); diff > maxClockSkew || diff < -maxClockSkew {
		return peerPub, nil, ErrHandshakeReplay
	}

	m.mu.RLock()
	pe := m.peers[respPub]
	m.mu.RUnlock()
	if pe == nil {
		return peerPub, nil, ErrUnknownPeer
	}

	// Serialize handshake processing per peer AND verify single-consumption of `pend` inside `pe.mu.Lock()`!
	pe.hsMu.Lock()
	defer pe.hsMu.Unlock()

	pe.mu.RLock()
	pend := pe.pending
	pe.mu.RUnlock()
	if pend == nil || time.Since(pend.createdAt) > maxHandshakeAckAge {
		return peerPub, nil, ErrHandshakeReplay
	}

	ssStatic, err := m.localPriv.SharedSecret(respPub)
	if err != nil {
		return peerPub, nil, err
	}
	ssInit, err := pend.ephPriv.SharedSecret(respPub)
	if err != nil {
		return peerPub, nil, err
	}
	ssEph, err := pend.ephPriv.SharedSecret(respEphPub)
	if err != nil {
		return peerPub, nil, err
	}
	ssResp, err := m.localPriv.SharedSecret(respEphPub)
	if err != nil {
		return peerPub, nil, err
	}

	keyInitToResp, keyRespToInit, ackKey, err := deriveSessionKeys(ssStatic, ssInit, ssEph, ssResp, m.localPub, respPub, pend.ephPub, respEphPub)
	if err != nil {
		return peerPub, nil, err
	}

	ackAEAD, err := newAESGCM(ackKey)
	if err != nil {
		return peerPub, nil, err
	}
	var zeroNonce [12]byte
	ackAAD := buildHandshakeAAD(respPub, respEphPub, ackTs)
	plain, err := ackAEAD.Open(nil, zeroNonce[:], ackProof, ackAAD)
	suite := string(plain)
	if err != nil || (pend.modern && suite != ackAES && (suite != ackChaCha || fips140.Enabled())) || (!pend.modern && suite != handshakeAckLabel) {
		return peerPub, nil, errors.New("crypto: handshake ack authentication failed")
	}

	txAEAD, err := sessionAEAD(keyInitToResp, suite)
	if err != nil {
		return peerPub, nil, err
	}
	rxAEAD, err := sessionAEAD(keyRespToInit, suite)
	if err != nil {
		return peerPub, nil, err
	}

	pe.mu.Lock()
	// CRITICAL NONCE-REUSE GUARD: verify `pe.pending` is still the exact unconsumed `pend` instance!
	if pe.pending != pend {
		pe.mu.Unlock()
		return peerPub, nil, ErrHandshakeReplay
	}
	pe.pending = nil
	pe.negotiatedSuite = pend.modern
	// The authenticated ACK is newer than any crossed initiation that the
	// responder abandoned. Reject such an initiation if it arrives late.
	pe.lastInitTs = max(pe.lastInitTs, ackTs)
	pe.active = &activeCipher{
		flowHints:   &pe.flowHints,
		txAEAD:      txAEAD,
		rxAEAD:      rxAEAD,
		established: time.Now(),
	}
	queuedPlain = pe.pendingPkts
	pe.pendingPkts = nil
	pe.mu.Unlock()

	return respPub, queuedPlain, nil
}

// SealPacket encrypts an outbound IP packet into a wire PacketData frame.
func (m *Manager) SealPacket(peerPub types.PublicKey, plainIPPkt []byte) ([]byte, error) {
	return m.sealPacket(nil, peerPub, plainIPPkt, false, nil)
}

// SealOrQueuePacket buffers the plaintext on ErrNoActiveSession under the
// same lock used to install a cipher and drain the queue.
func (m *Manager) SealOrQueuePacket(peerPub types.PublicKey, plainIPPkt []byte) ([]byte, error) {
	return m.SealOrQueuePacketInto(nil, peerPub, plainIPPkt, nil)
}

// SealOrQueuePacketInto uses dst as scratch for a complete wire frame when it
// has enough capacity. dst must not overlap the plaintext.
func (m *Manager) SealOrQueuePacketInto(dst []byte, peerPub types.PublicKey, plainIPPkt []byte, sendSealed func([]byte)) ([]byte, error) {
	return m.sealPacket(dst, peerPub, plainIPPkt, true, sendSealed)
}

func (m *Manager) sealPacket(dst []byte, peerPub types.PublicKey, plainIPPkt []byte, queue bool, sendSealed func([]byte)) ([]byte, error) {
	m.mu.RLock()
	pe := m.peers[peerPub]
	m.mu.RUnlock()
	if pe == nil {
		return nil, ErrUnknownPeer
	}

	pe.mu.RLock()
	ac := pe.active
	pe.mu.RUnlock()
	if ac == nil && queue {
		pe.mu.Lock()
		ac = pe.active
		if ac == nil {
			pe.queuePacketLocked(plainIPPkt, sendSealed)
		}
		pe.mu.Unlock()
	}
	if ac == nil {
		return nil, ErrNoActiveSession
	}

	counter := ac.txCounter.Add(1)
	if size := protocol.DataHeaderSize + len(plainIPPkt) + ac.txAEAD.Overhead(); cap(dst) < size {
		dst = make([]byte, size)
	}
	out := dst[:protocol.DataHeaderSize]
	protocol.WriteHeader(out, protocol.PacketData, ac.flowHints.Flags(plainIPPkt))
	copy(out[4:12], m.localPub[:8])
	binary.BigEndian.PutUint64(out[12:20], counter)

	nonce := borrowDataNonce(counter)
	// The authenticated sender prefix and counter are already on the wire.
	// Only the ciphertext destination is passed to Seal, so it cannot
	// overlap those authenticated header bytes.
	sealed := ac.txAEAD.Seal(dst[protocol.DataHeaderSize:protocol.DataHeaderSize], nonce[:], plainIPPkt, out[4:])
	dataNonces.Put(nonce)
	return dst[:protocol.DataHeaderSize+len(sealed)], nil
}

// OpenPacket authenticates, checks the anti-replay window, and decrypts an
// incoming PacketData frame. With ErrNoActiveSession the returned key is an
// authorized match for the header prefix, but unauthenticated by this frame.
func (m *Manager) OpenPacket(wirePkt []byte) (senderPub types.PublicKey, plainIPPkt []byte, err error) {
	return m.openPacket(wirePkt, nil, false)
}

// OpenPacketInPlace consumes an owned wire frame and reuses its ciphertext
// buffer for plaintext. The frame must not be used again, even on failure.
func (m *Manager) OpenPacketInPlace(wirePkt []byte) (types.PublicKey, []byte, error) {
	return m.openPacket(wirePkt, nil, true)
}

// OpenPacketInto decrypts an incoming PacketData frame directly into dst
// (appending plaintext to dst) with zero intermediate copy.
func (m *Manager) OpenPacketInto(dst, wirePkt []byte) (types.PublicKey, []byte, error) {
	return m.openPacket(wirePkt, dst, false)
}

func (m *Manager) openPacket(wirePkt, dst []byte, inPlace bool) (senderPub types.PublicKey, plainIPPkt []byte, err error) {
	prefix, counter, ct, err := protocol.DecodeDataPacket(wirePkt)
	if err != nil {
		return senderPub, nil, err
	}
	if counter == 0 || len(ct) < 16 { // Both negotiated AEADs use a 16-byte tag.
		return senderPub, nil, protocol.ErrShortPacket
	}

	m.mu.RLock()
	pe := m.byPrefix[prefix]
	m.mu.RUnlock()
	if pe == nil {
		return senderPub, nil, ErrUnknownPeer
	}

	pe.mu.RLock()
	ac := pe.active
	pe.mu.RUnlock()
	if ac == nil {
		return pe.peerPub, nil, ErrNoActiveSession
	}

	if inPlace {
		dst = ct[:0]
	}
	nonce := borrowDataNonce(counter)
	plain, err := ac.rxAEAD.Open(dst, nonce[:], ct, wirePkt[4:protocol.DataHeaderSize])
	dataNonces.Put(nonce)
	if err != nil {
		return senderPub, nil, fmt.Errorf("crypto: aead open failed: %w", err)
	}
	if !ac.replay.checkAndAccept(counter) {
		return senderPub, nil, ErrReplayPacket
	}
	ac.flowHints.Observe(plain[len(dst):], wirePkt[3])
	return pe.peerPub, plain, nil
}

// AEAD is an interface, so a local nonce passed to it would escape on each
// frame. Borrow one per operation; the first four bytes stay zero.
var dataNonces = sync.Pool{New: func() any { return new([12]byte) }}

func borrowDataNonce(counter uint64) *[12]byte {
	nonce := dataNonces.Get().(*[12]byte)
	binary.BigEndian.PutUint64(nonce[4:], counter)
	return nonce
}

func newAESGCM(key [32]byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func buildHandshakeAAD(staticPub, ephPub types.PublicKey, tsNano int64) []byte {
	out := make([]byte, 32+32+8)
	copy(out[0:32], staticPub[:])
	copy(out[32:64], ephPub[:])
	binary.BigEndian.PutUint64(out[64:72], uint64(tsNano))
	return out
}

func derivePeerControlKey(localPriv types.PrivateKey, localPub, peerPub types.PublicKey) ([32]byte, error) {
	return deriveSymmetricPeerKey(localPriv, localPub, peerPub, "acktier-ctrl-mac-salt-v1")
}

func deriveDirectionalMeshGMACKey(localPriv types.PrivateKey, senderPub, receiverPub types.PublicKey, salt [protocol.MeshBindSaltSize]byte) ([32]byte, error) {
	var out [32]byte
	peerPub := receiverPub
	if peerPub == localPriv.Public() {
		peerPub = senderPub
	}
	ss, err := localPriv.SharedSecret(peerPub)
	if err != nil {
		return out, err
	}
	var info [64 + protocol.MeshBindSaltSize]byte
	copy(info[0:32], senderPub[:])
	copy(info[32:64], receiverPub[:])
	copy(info[64:], salt[:])
	raw, err := hkdf.Key(sha256.New, ss[:], []byte("acktier-mesh-gmac-v2"), string(info[:]), 32)
	if err != nil {
		return out, err
	}
	copy(out[:], raw)
	return out, nil
}

func deriveSymmetricPeerKey(localPriv types.PrivateKey, localPub, peerPub types.PublicKey, salt string) ([32]byte, error) {
	var out [32]byte
	ss, err := localPriv.SharedSecret(peerPub)
	if err != nil {
		return out, err
	}
	var info [64]byte
	if bytes.Compare(localPub[:], peerPub[:]) <= 0 {
		copy(info[0:32], localPub[:])
		copy(info[32:64], peerPub[:])
	} else {
		copy(info[0:32], peerPub[:])
		copy(info[32:64], localPub[:])
	}
	raw, err := hkdf.Key(sha256.New, ss[:], []byte(salt), string(info[:]), 32)
	if err != nil {
		return out, err
	}
	copy(out[:], raw)
	return out, nil
}

func deriveHandshakeInitKey(ssStatic, ssInit [32]byte, initPub, respPub, initEph types.PublicKey) ([32]byte, error) {
	var ikm [64]byte
	copy(ikm[0:32], ssStatic[:])
	copy(ikm[32:64], ssInit[:])

	var info [96]byte
	copy(info[0:32], initPub[:])
	copy(info[32:64], respPub[:])
	copy(info[64:96], initEph[:])

	raw, err := hkdf.Key(sha256.New, ikm[:], []byte("acktier-hs-init-salt-v1"), string(info[:]), 32)
	var out [32]byte
	if err != nil {
		return out, err
	}
	copy(out[:], raw)
	return out, nil
}

func deriveSessionKeys(ssStatic, ssInit, ssEph, ssResp [32]byte, initPub, respPub, initEph, respEph types.PublicKey) (initToResp, respToInit, ackKey [32]byte, err error) {
	var ikm [128]byte
	copy(ikm[0:32], ssStatic[:])
	copy(ikm[32:64], ssInit[:])
	copy(ikm[64:96], ssEph[:])
	copy(ikm[96:128], ssResp[:])

	var info [128]byte
	copy(info[0:32], initPub[:])
	copy(info[32:64], respPub[:])
	copy(info[64:96], initEph[:])
	copy(info[96:128], respEph[:])

	raw, err := hkdf.Key(sha256.New, ikm[:], []byte("acktier-session-keys-v1"), string(info[:]), 96)
	if err != nil {
		return initToResp, respToInit, ackKey, err
	}
	copy(initToResp[:], raw[0:32])
	copy(respToInit[:], raw[32:64])
	copy(ackKey[:], raw[64:96])
	return initToResp, respToInit, ackKey, nil
}
