package crypto

import (
	"encoding/binary"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

const meshGMACClockSkew = 30 * time.Second

func (m *Manager) MeshTxSalt(next types.PublicKey) ([protocol.MeshBindSaltSize]byte, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if pe := m.peers[next]; pe != nil && pe.txGMAC != nil {
		return pe.txGMACSalt, true
	}
	return [protocol.MeshBindSaltSize]byte{}, false
}

// AcceptMeshBind advances the authenticated bind timestamp and receive key
// together. Concurrent binds cannot install an older key after a newer one.
func (m *Manager) AcceptMeshBind(sender types.PublicKey, sentAt int64, salt [protocol.MeshBindSaltSize]byte) (ok, rotated bool) {
	if age := time.Since(time.Unix(0, sentAt)); age > meshGMACClockSkew || age < -meshGMACClockSkew {
		return false, false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	pe := m.peers[sender]
	if pe == nil {
		return false, false
	}
	pe.mu.Lock()
	defer pe.mu.Unlock()
	cur := pe.rxGMAC.Load()
	if cur != nil && cur.salt == salt {
		// Parallel stream lanes for the same active generation can deliver
		// MeshBind slightly out of timestamp order across distinct sockets;
		// admit them without rolling back the monotonic rotation watermark.
		if sentAt < pe.lastMeshBindTs-int64(meshGMACClockSkew) {
			return false, false
		}
		if sentAt > pe.lastMeshBindTs {
			pe.lastMeshBindTs = sentAt
		}
		return true, false
	}
	if sentAt <= pe.lastMeshBindTs {
		return false, false
	}
	key, err := deriveDirectionalMeshGMACKey(m.localPriv, sender, m.localPub, salt)
	if err != nil {
		return false, false
	}
	aead, err := newAESGCM(key)
	if err != nil {
		return false, false
	}
	pe.rxGMAC.Store(&meshRxGMAC{aead: aead, salt: salt})
	rotated = cur != nil
	pe.lastMeshBindTs = sentAt
	return true, rotated
}

// EncodeMeshFast reserves the nonce and signs with the same authorization's
// key. A nil packet and error allow the caller to fall back to legacy framing.
func (m *Manager) EncodeMeshFast(dst []byte, next types.PublicKey, frame protocol.MeshForward, inPlace bool) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	pe := m.peers[next]
	if pe == nil || pe.txGMAC == nil {
		return nil, nil
	}
	seq := pe.txGMACSeq.Add(1)
	if seq == 0 || seq >= 1<<62 {
		return nil, nil
	}
	frame.Sequence = seq
	if inPlace {
		return protocol.ReencodeMeshFastInPlace(dst, frame, next, pe.signMeshGMAC)
	}
	return protocol.EncodeMeshFastInto(dst, frame, next, pe.signMeshGMAC)
}

// EncodeMeshCircuitData authenticates a PacketMeshCircuitData frame with the
// peer's directional AES-GMAC key and monotonic sequence number. Returns (nil, nil)
// if GMAC is not bound yet so callers can fall back to per-hop MAC.
func (m *Manager) EncodeMeshCircuitData(dst []byte, next types.PublicKey, id protocol.MeshCircuitID, sentAt int64, inner []byte) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	pe := m.peers[next]
	if pe == nil || pe.txGMAC == nil {
		return nil, nil
	}
	seq := pe.txGMACSeq.Add(1)
	if seq == 0 || seq >= 1<<62 {
		return nil, nil
	}
	return protocol.EncodeMeshCircuitDataGMACInto(dst, id, sentAt, seq, inner, next, pe.signMeshGMAC)
}

func (pe *peerEntry) signMeshGMAC(_ types.PublicKey, _ int64, seq uint64, fullFrame []byte) ([protocol.ControlAuthTagSize]byte, error) {
	sc := pe.gmacScratch.Get().(*meshGMACScratch)
	binary.BigEndian.PutUint64(sc.nonce[4:], seq)
	pe.txGMAC.Seal(sc.tag[:0], sc.nonce[:], nil, fullFrame)
	tag := sc.tag
	pe.gmacScratch.Put(sc)
	return tag, nil
}

// VerifyMeshGMAC authenticates and admits a frame using the same receive
// generation for both operations.
func (m *Manager) VerifyMeshGMAC(sender types.PublicKey, second int64, seq uint64, fullFrame []byte, tag [protocol.ControlAuthTagSize]byte) bool {
	now := time.Now().Unix()
	skew := int64(meshGMACClockSkew / time.Second)
	if seq == 0 || second < now-skew || second > now+skew {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	pe := m.peers[sender]
	if pe == nil {
		return false
	}
	rx := pe.rxGMAC.Load()
	return rx != nil && pe.verifyMeshGMACTag(rx, seq, fullFrame, tag) &&
		rx.replay.checkAndAccept(seq) && pe.rxGMAC.Load() == rx
}

func (pe *peerEntry) verifyMeshGMACTag(rx *meshRxGMAC, seq uint64, fullFrame []byte, tag [protocol.ControlAuthTagSize]byte) bool {
	sc := pe.gmacScratch.Get().(*meshGMACScratch)
	binary.BigEndian.PutUint64(sc.nonce[4:], seq)
	sc.tag = tag
	_, err := rx.aead.Open(nil, sc.nonce[:], sc.tag[:], fullFrame)
	pe.gmacScratch.Put(sc)
	return err == nil
}
