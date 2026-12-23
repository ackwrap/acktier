package tun

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/bits"
	"net/netip"
	"sync"
)

const (
	virtioNetHdrLen = 10

	virtioNetHdrFlagNeedsCsum = 1

	virtioNetHdrGSONone  = 0
	virtioNetHdrGSOTCPv4 = 1
	virtioNetHdrGSOTCPv6 = 4

	tcpFlagFIN = 0x01
	tcpFlagSYN = 0x02
	tcpFlagRST = 0x04
	tcpFlagPSH = 0x08
	tcpFlagURG = 0x20
	tcpFlagECE = 0x40
	tcpFlagCWR = 0x80

	virtioIPProtoTCP = 6

	maxGROFlows = 32
	maxGROVecs  = 64
)

var errInvalidVirtioFrame = errors.New("tun: invalid virtio-net offload frame")

type virtioNetHdr struct {
	flags      uint8
	gsoType    uint8
	hdrLen     uint16
	gsoSize    uint16
	csumStart  uint16
	csumOffset uint16
}

func decodeVirtioNetHdr(b []byte) virtioNetHdr {
	return virtioNetHdr{
		flags:      b[0],
		gsoType:    b[1],
		hdrLen:     binary.NativeEndian.Uint16(b[2:4]),
		gsoSize:    binary.NativeEndian.Uint16(b[4:6]),
		csumStart:  binary.NativeEndian.Uint16(b[6:8]),
		csumOffset: binary.NativeEndian.Uint16(b[8:10]),
	}
}

func encodeVirtioNetHdr(dst []byte, h virtioNetHdr) {
	dst[0] = h.flags
	dst[1] = h.gsoType
	binary.NativeEndian.PutUint16(dst[2:4], h.hdrLen)
	binary.NativeEndian.PutUint16(dst[4:6], h.gsoSize)
	binary.NativeEndian.PutUint16(dst[6:8], h.csumStart)
	binary.NativeEndian.PutUint16(dst[8:10], h.csumOffset)
}

// internetChecksum computes the RFC 1071 16-bit one's-complement checksum using
// a 64-bit carry-accumulating loop (4-6x faster than scalar uint16).
func internetChecksum(data []byte, initial uint32) uint16 {
	var acc uint64
	var carry uint64
	for len(data) >= 8 {
		v := binary.BigEndian.Uint64(data[:8])
		acc, carry = bits.Add64(acc, v, carry)
		data = data[8:]
	}
	if len(data) >= 4 {
		v := uint64(binary.BigEndian.Uint32(data[:4]))
		acc, carry = bits.Add64(acc, v, carry)
		data = data[4:]
	}
	if len(data) >= 2 {
		v := uint64(binary.BigEndian.Uint16(data[:2]))
		acc, carry = bits.Add64(acc, v, carry)
		data = data[2:]
	}
	if len(data) == 1 {
		acc, carry = bits.Add64(acc, uint64(data[0])<<8, carry)
	}
	acc, carry = bits.Add64(acc, uint64(initial), carry)
	acc += carry
	sum := (acc & 0xffffffff) + (acc >> 32)
	sum = (sum & 0xffff) + (sum >> 16)
	sum = (sum & 0xffff) + (sum >> 16)
	return ^uint16(sum)
}

func ipv4PseudoSum(ipHdr []byte, proto uint8, payloadLen int) uint32 {
	var sum uint32
	for i := 12; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ipHdr[i : i+2]))
	}
	sum += uint32(proto)
	sum += uint32(payloadLen)
	return sum
}

func ipv6PseudoSum(ipHdr []byte, proto uint8, payloadLen int) uint32 {
	var sum uint32
	for i := 8; i < 40; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ipHdr[i : i+2]))
	}
	sum += uint32(proto)
	sum += uint32(payloadLen)
	return sum
}

func foldPartialChecksum(sum uint32) uint16 {
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return uint16(sum)
}

// virtioGSOReader lazily splits a raw Linux virtio-net TUN frame directly into
// caller-supplied destination buffers without an intermediate slab copy.
type virtioGSOReader struct {
	pkt         []byte
	hdr         virtioNetHdr
	isGSO       bool
	isV4        bool
	ipHdrLen    int
	tcpHdrLen   int
	totalHdrLen int
	gsoSize     int
	baseSeq     uint32
	origFlags   uint8
	baseIPID    uint16
	payloadOff  int
	segIdx      uint16
	done        bool
}

func (r *virtioGSOReader) reset(frame []byte) error {
	r.done = true
	if len(frame) < virtioNetHdrLen+20 {
		return errInvalidVirtioFrame
	}
	hdr := decodeVirtioNetHdr(frame[:virtioNetHdrLen])
	pkt := frame[virtioNetHdrLen:]
	gsoType := hdr.gsoType & 0x7f

	if gsoType == virtioNetHdrGSONone {
		r.pkt = pkt
		r.hdr = hdr
		r.isGSO = false
		r.done = false
		return nil
	}
	if gsoType != virtioNetHdrGSOTCPv4 && gsoType != virtioNetHdrGSOTCPv6 {
		return errInvalidVirtioFrame
	}
	gsoSize := int(hdr.gsoSize)
	if gsoSize == 0 {
		return errInvalidVirtioFrame
	}
	isV4 := gsoType == virtioNetHdrGSOTCPv4
	var ipHdrLen int
	if isV4 {
		if len(pkt) < 20 || pkt[0]>>4 != 4 || pkt[9] != virtioIPProtoTCP {
			return errInvalidVirtioFrame
		}
		ipHdrLen = int(pkt[0]&0x0f) * 4
		if ipHdrLen < 20 || len(pkt) < ipHdrLen+20 {
			return errInvalidVirtioFrame
		}
		r.baseIPID = binary.BigEndian.Uint16(pkt[4:6])
	} else {
		if len(pkt) < 40 || pkt[0]>>4 != 6 || pkt[6] != virtioIPProtoTCP {
			return errInvalidVirtioFrame
		}
		ipHdrLen = 40
		if len(pkt) < ipHdrLen+20 {
			return errInvalidVirtioFrame
		}
		r.baseIPID = 0
	}
	tcpHdrLen := int(pkt[ipHdrLen+12]>>4) * 4
	totalHdrLen := ipHdrLen + tcpHdrLen
	if tcpHdrLen < 20 || totalHdrLen >= len(pkt) {
		return errInvalidVirtioFrame
	}
	r.pkt = pkt
	r.hdr = hdr
	r.isGSO = true
	r.isV4 = isV4
	r.ipHdrLen = ipHdrLen
	r.tcpHdrLen = tcpHdrLen
	r.totalHdrLen = totalHdrLen
	r.gsoSize = gsoSize
	r.baseSeq = binary.BigEndian.Uint32(pkt[ipHdrLen+4 : ipHdrLen+8])
	r.origFlags = pkt[ipHdrLen+13]
	r.payloadOff = 0
	r.segIdx = 0
	r.done = false
	return nil
}

func (r *virtioGSOReader) hasMore() bool { return !r.done }

// next copies the next segment directly into dst (single copy, zero slab).
func (r *virtioGSOReader) next(dst []byte) (int, error) {
	if r.done {
		return 0, nil
	}
	if !r.isGSO {
		r.done = true
		n := copy(dst, r.pkt)
		if n < len(r.pkt) {
			return 0, errInvalidVirtioFrame
		}
		seg := dst[:n]
		if r.hdr.flags&virtioNetHdrFlagNeedsCsum != 0 {
			csStart := int(r.hdr.csumStart)
			csOff := csStart + int(r.hdr.csumOffset)
			if csStart >= len(seg) || csOff+2 > len(seg) {
				return 0, errInvalidVirtioFrame
			}
			seg[csOff], seg[csOff+1] = 0, 0
			if err := finalizeL4Checksum(seg, csStart, csOff); err != nil {
				return 0, err
			}
		}
		return n, nil
	}

	payload := r.pkt[r.totalHdrLen:]
	segLen := min(r.gsoSize, len(payload)-r.payloadOff)
	pktLen := r.totalHdrLen + segLen
	if len(dst) < pktLen {
		r.done = true
		return 0, errInvalidVirtioFrame
	}
	seg := dst[:pktLen]
	copy(seg[:r.totalHdrLen], r.pkt[:r.totalHdrLen])
	copy(seg[r.totalHdrLen:], payload[r.payloadOff:r.payloadOff+segLen])

	flags := r.origFlags
	if r.payloadOff > 0 {
		flags &^= tcpFlagCWR
	}
	if r.payloadOff+segLen < len(payload) {
		flags &^= tcpFlagFIN | tcpFlagPSH
	}
	seg[r.ipHdrLen+13] = flags
	binary.BigEndian.PutUint32(seg[r.ipHdrLen+4:r.ipHdrLen+8], r.baseSeq+uint32(r.payloadOff))

	tcpLen := r.tcpHdrLen + segLen
	seg[r.ipHdrLen+16], seg[r.ipHdrLen+17] = 0, 0
	var pseudo uint32
	if r.isV4 {
		binary.BigEndian.PutUint16(seg[2:4], uint16(pktLen))
		binary.BigEndian.PutUint16(seg[4:6], r.baseIPID+r.segIdx)
		seg[10], seg[11] = 0, 0
		binary.BigEndian.PutUint16(seg[10:12], internetChecksum(seg[:r.ipHdrLen], 0))
		pseudo = ipv4PseudoSum(seg[:r.ipHdrLen], virtioIPProtoTCP, tcpLen)
	} else {
		binary.BigEndian.PutUint16(seg[4:6], uint16(tcpLen))
		pseudo = ipv6PseudoSum(seg[:r.ipHdrLen], virtioIPProtoTCP, tcpLen)
	}
	binary.BigEndian.PutUint16(seg[r.ipHdrLen+16:r.ipHdrLen+18], internetChecksum(seg[r.ipHdrLen:], pseudo))

	r.payloadOff += segLen
	r.segIdx++
	if r.payloadOff >= len(payload) {
		r.done = true
	}
	return pktLen, nil
}

func finalizeL4Checksum(pkt []byte, csStart, csOff int) error {
	ver := pkt[0] >> 4
	var proto uint8
	var pseudo uint32
	switch ver {
	case 4:
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || csStart < ihl {
			return errInvalidVirtioFrame
		}
		proto = pkt[9]
		pseudo = ipv4PseudoSum(pkt[:ihl], proto, len(pkt)-csStart)
	case 6:
		if len(pkt) < 40 || csStart < 40 {
			return errInvalidVirtioFrame
		}
		proto = pkt[6]
		pseudo = ipv6PseudoSum(pkt[:40], proto, len(pkt)-csStart)
	default:
		return errInvalidVirtioFrame
	}
	csum := internetChecksum(pkt[csStart:], pseudo)
	if proto == 17 && csum == 0 {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(pkt[csOff:csOff+2], csum)
	return nil
}

type tcpGROFlowKey struct {
	srcIP   netip.Addr
	dstIP   netip.Addr
	srcPort uint16
	dstPort uint16
	ipHLen  uint8
	tcpHLen uint8
	tosOrTC uint8
	ttl     uint8
	isV4    bool
}

type parsedTCPForGRO struct {
	key        tcpGROFlowKey
	seq        uint32
	ack        uint32
	window     uint16
	flags      uint8
	payloadLen int
	ok         bool
}

func parseTCPForGRO(pkt []byte) parsedTCPForGRO {
	var p parsedTCPForGRO
	if len(pkt) < 40 {
		return p
	}
	ver := pkt[0] >> 4
	var ipHLen int
	if ver == 4 {
		ipHLen = int(pkt[0]&0x0f) * 4
		if ipHLen < 20 || pkt[9] != virtioIPProtoTCP {
			return p
		}
		if binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0 {
			return p
		}
		totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
		if totalLen != len(pkt) || len(pkt) < ipHLen+20 {
			return p
		}
		p.key.isV4 = true
		p.key.srcIP = netip.AddrFrom4([4]byte(pkt[12:16]))
		p.key.dstIP = netip.AddrFrom4([4]byte(pkt[16:20]))
		p.key.tosOrTC = pkt[1]
		p.key.ttl = pkt[8]
	} else if ver == 6 {
		if pkt[6] != virtioIPProtoTCP {
			return p
		}
		ipHLen = 40
		payloadLen := int(binary.BigEndian.Uint16(pkt[4:6]))
		if 40+payloadLen != len(pkt) || len(pkt) < 60 {
			return p
		}
		p.key.srcIP = netip.AddrFrom16([16]byte(pkt[8:24]))
		p.key.dstIP = netip.AddrFrom16([16]byte(pkt[24:40]))
		p.key.tosOrTC = uint8((binary.BigEndian.Uint16(pkt[0:2]) >> 4) & 0xff)
		p.key.ttl = pkt[7]
	} else {
		return p
	}
	p.key.srcPort = binary.BigEndian.Uint16(pkt[ipHLen : ipHLen+2])
	p.key.dstPort = binary.BigEndian.Uint16(pkt[ipHLen+2 : ipHLen+4])
	tcpHLen := int(pkt[ipHLen+12]>>4) * 4
	if tcpHLen < 20 || ipHLen+tcpHLen >= len(pkt) {
		return p
	}
	flags := pkt[ipHLen+13]
	if flags&(tcpFlagSYN|tcpFlagRST|tcpFlagURG|tcpFlagCWR|tcpFlagECE) != 0 {
		return p
	}
	p.key.ipHLen = uint8(ipHLen)
	p.key.tcpHLen = uint8(tcpHLen)
	p.seq = binary.BigEndian.Uint32(pkt[ipHLen+4 : ipHLen+8])
	p.ack = binary.BigEndian.Uint32(pkt[ipHLen+8 : ipHLen+12])
	p.window = binary.BigEndian.Uint16(pkt[ipHLen+14 : ipHLen+16])
	p.flags = flags
	p.payloadLen = len(pkt) - ipHLen - tcpHLen
	p.ok = true
	return p
}

type groFlowSlot struct {
	active    bool
	key       tcpGROFlowKey
	firstBuf  []byte // starts at offset - virtioNetHdrLen
	ipHLen    int
	tcpHLen   int
	hdrLen    int
	gsoSize   int
	nextSeq   uint32
	ack       uint32
	window    uint16
	lastFlags uint8
	totalLen  int
	vecs      [maxGROVecs][]byte
	nVecs     int
}

func (s *groFlowSlot) flush(writeVec func(vecs [][]byte) error) error {
	if !s.active {
		return nil
	}
	s.active = false
	if s.nVecs == 1 {
		encodeVirtioNetHdr(s.firstBuf[:virtioNetHdrLen], virtioNetHdr{gsoType: virtioNetHdrGSONone})
		return writeVec(s.vecs[:1])
	}
	gsoType := uint8(virtioNetHdrGSOTCPv6)
	if s.key.isV4 {
		gsoType = virtioNetHdrGSOTCPv4
	}
	encodeVirtioNetHdr(s.firstBuf[:virtioNetHdrLen], virtioNetHdr{
		flags:      virtioNetHdrFlagNeedsCsum,
		gsoType:    gsoType,
		hdrLen:     uint16(s.hdrLen),
		gsoSize:    uint16(s.gsoSize),
		csumStart:  uint16(s.ipHLen),
		csumOffset: 16,
	})
	pkt := s.firstBuf[virtioNetHdrLen:]
	pkt[s.ipHLen+13] = s.lastFlags
	tcpLen := s.totalLen - s.ipHLen
	if s.key.isV4 {
		binary.BigEndian.PutUint16(pkt[2:4], uint16(s.totalLen))
		pkt[10], pkt[11] = 0, 0
		binary.BigEndian.PutUint16(pkt[10:12], internetChecksum(pkt[:s.ipHLen], 0))
		binary.BigEndian.PutUint16(pkt[s.ipHLen+16:s.ipHLen+18], foldPartialChecksum(ipv4PseudoSum(pkt[:s.ipHLen], virtioIPProtoTCP, tcpLen)))
	} else {
		binary.BigEndian.PutUint16(pkt[4:6], uint16(tcpLen))
		binary.BigEndian.PutUint16(pkt[s.ipHLen+16:s.ipHLen+18], foldPartialChecksum(ipv6PseudoSum(pkt[:s.ipHLen], virtioIPProtoTCP, tcpLen)))
	}
	return writeVec(s.vecs[:s.nVecs])
}

type groBatchState struct {
	slots     [maxGROFlows]groFlowSlot
	singleVec [1][]byte
}

var groBatchStatePool = sync.Pool{
	New: func() any { return new(groBatchState) },
}

// coalesceVirtioGROVec coalesces interleaved multi-flow TCP packets in packets
// (each with offset >= virtioNetHdrLen headroom) into scatter-gather iovec slices
// passed to writeVec with zero payload copy and zero heap allocations.
func coalesceVirtioGROVec(packets [][]byte, offset int, writeVec func(vecs [][]byte) error) error {
	if offset < virtioNetHdrLen {
		return errInvalidVirtioFrame
	}
	st := groBatchStatePool.Get().(*groBatchState)
	used := 0
	defer func() {
		for i := range used {
			s := &st.slots[i]
			s.active = false
			s.firstBuf = nil
			clear(s.vecs[:s.nVecs])
			s.nVecs = 0
		}
		st.singleVec[0] = nil
		groBatchStatePool.Put(st)
	}()
	slots := &st.slots

	emitSingle := func(raw []byte) error {
		frame := raw[offset-virtioNetHdrLen:]
		encodeVirtioNetHdr(frame[:virtioNetHdrLen], virtioNetHdr{gsoType: virtioNetHdrGSONone})
		st.singleVec[0] = frame
		return writeVec(st.singleVec[:1])
	}

	for _, raw := range packets {
		pkt := raw[offset:]
		p := parseTCPForGRO(pkt)
		if !p.ok {
			// A pure ACK, FIN or RST can belong to a buffered data flow.
			// Preserve order within its tuple even when TCP options differ.
			// UDP and ICMP cannot belong to any pending TCP flow. Unknown
			// headers and fragments retain the conservative flush.
			unrelated := len(pkt) >= 20 && pkt[0]>>4 == 4 && (pkt[9] == 17 || pkt[9] == 1) ||
				len(pkt) >= 40 && pkt[0]>>4 == 6 && (pkt[6] == 17 || pkt[6] == 58)
			for i := range used {
				if unrelated {
					break
				}
				k := slots[i].key
				if p.key.srcIP.IsValid() && (k.srcIP != p.key.srcIP || k.dstIP != p.key.dstIP || k.srcPort != p.key.srcPort || k.dstPort != p.key.dstPort) {
					continue
				}
				if err := slots[i].flush(writeVec); err != nil {
					return err
				}
			}
			if err := emitSingle(raw); err != nil {
				return err
			}
			continue
		}

		// Search existing active flow slot.
		match := -1
		for i := range used {
			if slots[i].active && slots[i].key == p.key {
				match = i
				break
			}
		}

		if match >= 0 {
			s := &slots[match]
			canMerge := p.seq == s.nextSeq &&
				p.ack == s.ack &&
				p.window == s.window &&
				p.payloadLen <= s.gsoSize &&
				s.totalLen+p.payloadLen <= 65535 &&
				s.nVecs < maxGROVecs
			if canMerge && s.tcpHLen > 20 {
				firstPkt := s.firstBuf[virtioNetHdrLen:]
				canMerge = bytes.Equal(firstPkt[s.ipHLen+20:s.hdrLen], pkt[s.ipHLen+20:s.hdrLen])
			}
			if canMerge {
				s.vecs[s.nVecs] = pkt[s.hdrLen:]
				s.nVecs++
				s.nextSeq += uint32(p.payloadLen)
				s.totalLen += p.payloadLen
				s.lastFlags |= p.flags
				if p.payloadLen < s.gsoSize || p.flags&(tcpFlagFIN|tcpFlagPSH) != 0 {
					if err := s.flush(writeVec); err != nil {
						return err
					}
				}
				continue
			}
			// Out-of-order or incompatible segment for this flow: flush old slot first to preserve order.
			if err := s.flush(writeVec); err != nil {
				return err
			}
		}

		// Cannot start a new coalescing run on FIN/PSH; emit immediately.
		if p.flags&(tcpFlagFIN|tcpFlagPSH) != 0 {
			if err := emitSingle(raw); err != nil {
				return err
			}
			continue
		}

		// Find an inactive slot or append a new one.
		slotIdx := match
		if slotIdx < 0 {
			for i := range used {
				if !slots[i].active {
					slotIdx = i
					break
				}
			}
			if slotIdx < 0 {
				if used < maxGROFlows {
					slotIdx = used
					used++
				} else {
					// Table full: flush slot 0 and reuse it.
					if err := slots[0].flush(writeVec); err != nil {
						return err
					}
					slotIdx = 0
				}
			}
		}
		s := &slots[slotIdx]
		frame := raw[offset-virtioNetHdrLen:]
		s.active = true
		s.key = p.key
		s.firstBuf = frame
		s.ipHLen = int(p.key.ipHLen)
		s.tcpHLen = int(p.key.tcpHLen)
		s.hdrLen = s.ipHLen + s.tcpHLen
		s.gsoSize = p.payloadLen
		s.nextSeq = p.seq + uint32(p.payloadLen)
		s.ack = p.ack
		s.window = p.window
		s.lastFlags = p.flags
		s.totalLen = len(pkt)
		s.vecs[0] = frame
		s.nVecs = 1
	}

	for i := range used {
		if slots[i].active {
			if err := slots[i].flush(writeVec); err != nil {
				return err
			}
		}
	}
	return nil
}
