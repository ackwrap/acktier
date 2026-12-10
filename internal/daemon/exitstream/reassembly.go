package exitstream

import (
	"slices"
	"sort"
)

type rxSegment struct {
	seq  uint32
	data []byte
}

func (seg rxSegment) end() uint32 { return seg.seq + uint32(len(seg.data)) }

// Never SACK overlapping ranges twice. A segment discarded here can be
// retransmitted at the head, where drainOOOLocked reconciles any overlap.
func (s *Stream) storeOOOLocked(seq uint32, data []byte) {
	i := sort.Search(len(s.rxOOO), func(i int) bool { return !seqBefore(s.rxOOO[i].seq, seq) })
	end := seq + uint32(len(data))
	if i > 0 && seqAfter(s.rxOOO[i-1].end(), seq) ||
		i < len(s.rxOOO) && seqAfter(end, s.rxOOO[i].seq) {
		return
	}
	s.rxOOO = slices.Insert(s.rxOOO, i, rxSegment{seq, data})
	s.rxOOOBytes += len(data)
}

func (s *Stream) drainOOOLocked() {
	for len(s.rxOOO) > 0 && !seqAfter(s.rxOOO[0].seq, s.rxNext) {
		seg := s.rxOOO[0]
		s.rxOOO[0] = rxSegment{}
		s.rxOOO = s.rxOOO[1:]
		s.rxOOOBytes -= len(seg.data)
		if seqAfter(seg.end(), s.rxNext) {
			data := seg.data[s.rxNext-seg.seq:]
			s.rxChunks = append(s.rxChunks, data)
			s.rxReadyBytes += len(data)
			s.rxNext = seg.end()
		}
	}
	if s.rxFinSet && s.rxNext == s.rxFinSeq {
		s.remoteEOF = true
	}
}
