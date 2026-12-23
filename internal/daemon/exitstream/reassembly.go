package exitstream

import (
	"slices"
	"sort"
)

// Mark only the segments covered by a block. Store relative run lengths so
// cumulative ACKs and slice compaction cannot invalidate cached offsets.
func (s *Stream) markSACKLocked(active []txSegment, b SACKBlock) {
	if !seqBefore(b.Start, b.End) || seqAfter(b.End, s.txNext) {
		return
	}
	start := sort.Search(len(active), func(i int) bool { return !seqBefore(active[i].seq, b.Start) })
	i := start
	for i < len(active) && !seqAfter(active[i].endSeq(), b.End) {
		seg := &active[i]
		if seg.sacked {
			i += max(1, seg.sackRun)
			continue
		}
		if s.txSacked == 0 || seqAfter(seg.endSeq(), s.txSackEnd) {
			s.txSackEnd = seg.endSeq()
		}
		s.txSacked++
		seg.sacked = true
		seg.sackRun = 1
		i++
	}
	if i > start {
		active[start].sackRun = i - start
	}
}

type rxSegment struct {
	// Only the first and last segment of a contiguous run need its length.
	run  int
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
	first, last := i, i
	if i > 0 && s.rxOOO[i-1].end() == seq {
		first -= s.rxOOO[i-1].run
	}
	if i < len(s.rxOOO) && end == s.rxOOO[i].seq {
		last += s.rxOOO[i].run
	}
	s.rxOOO = slices.Insert(s.rxOOO, i, rxSegment{seq: seq, data: data})
	s.rxOOO[first].run = last - first + 1
	s.rxOOO[last].run = last - first + 1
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
