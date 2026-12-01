package quic

import (
	"errors"

	"github.com/ackwrap/acktier/third_party/quic-go/internal/protocol"
	"github.com/ackwrap/acktier/third_party/quic-go/internal/utils"
	"github.com/ackwrap/acktier/third_party/quic-go/internal/utils/tree"
	"github.com/ackwrap/acktier/third_party/quic-go/internal/wire"
)

// byteInterval is an interval from one ByteCount to the other
type byteInterval struct {
	Start protocol.ByteCount
	End   protocol.ByteCount
}

type frameSorterEntry struct {
	Data      []byte
	DoneFrame *wire.StreamFrame
	DoneCb    func()
}

func releaseFrameSorterEntry(doneFrame *wire.StreamFrame, doneCb func()) {
	if doneFrame != nil {
		doneFrame.PutBack()
	}
	if doneCb != nil {
		doneCb()
	}
}

type frameSorter struct {
	queue      map[protocol.ByteCount]frameSorterEntry
	readPos    protocol.ByteCount
	nextOffset protocol.ByteCount
	inOrder    bool
	gapTree    *tree.Btree[utils.ByteInterval]
}

var errDuplicateStreamData = errors.New("duplicate stream data")

func newFrameSorter() *frameSorter {
	return &frameSorter{
		gapTree: tree.New[utils.ByteInterval](),
		queue:   make(map[protocol.ByteCount]frameSorterEntry),
		inOrder: true,
	}
}

func (s *frameSorter) Push(data []byte, offset protocol.ByteCount, doneCb func()) error {
	return s.pushEntry(data, offset, nil, doneCb)
}

func (s *frameSorter) PushFrame(frame *wire.StreamFrame) error {
	return s.pushEntry(frame.Data, frame.Offset, frame, nil)
}

func (s *frameSorter) pushEntry(data []byte, offset protocol.ByteCount, doneFrame *wire.StreamFrame, doneCb func()) error {
	err := s.push(data, offset, doneFrame, doneCb)
	if err == errDuplicateStreamData {
		releaseFrameSorterEntry(doneFrame, doneCb)
		return nil
	}
	return err
}

func (s *frameSorter) push(data []byte, offset protocol.ByteCount, doneFrame *wire.StreamFrame, doneCb func()) error {
	if len(data) == 0 {
		return errDuplicateStreamData
	}

	start := offset
	end := offset + protocol.ByteCount(len(data))

	// Fast path when all prior bytes up to s.nextOffset have been received contiguously.
	if s.inOrder {
		if end <= s.nextOffset {
			return errDuplicateStreamData
		}
		if start <= s.nextOffset {
			var wasCut bool
			if start < s.nextOffset {
				data = data[s.nextOffset-start:]
				start = s.nextOffset
				wasCut = true
			}
			if wasCut && len(data) < protocol.MinStreamFrameBufferSize {
				newData := make([]byte, len(data))
				copy(newData, data)
				data = newData
				releaseFrameSorterEntry(doneFrame, doneCb)
				doneFrame = nil
				doneCb = nil
			}
			s.nextOffset = end
			s.queue[start] = frameSorterEntry{Data: data, DoneFrame: doneFrame, DoneCb: doneCb}
			return nil
		}
		// First out-of-order frame: materialize the single open gap into gapTree.
		s.gapTree.Insert(utils.ByteInterval{Start: s.nextOffset, End: protocol.MaxByteCount})
		s.inOrder = false
	}

	covInterval := utils.ByteInterval{Start: start, End: end}

	gaps := s.gapTree.Match(covInterval)

	if len(gaps) == 0 {
		// No overlap with any existing gap
		return errDuplicateStreamData
	}

	startGap := gaps[0]
	endGap := gaps[len(gaps)-1]
	startGapEqualsEndGap := len(gaps) == 1

	if startGapEqualsEndGap && end <= startGap.Start {
		return errDuplicateStreamData
	}

	startsInGap := covInterval.Start >= startGap.Start && covInterval.Start <= startGap.End
	endsInGap := covInterval.End >= endGap.Start && covInterval.End < endGap.End

	startGapEnd := startGap.End // save it, in case startGap is modified
	endGapStart := endGap.Start // save it, in case endGap is modified
	endGapEnd := endGap.End     // save it, in case endGap is modified

	var adjustedStartGapEnd bool
	var wasCut bool

	pos := start
	var hasReplacedAtLeastOne bool
	for {
		oldEntry, ok := s.queue[pos]
		if !ok {
			break
		}
		oldEntryLen := protocol.ByteCount(len(oldEntry.Data))
		if end-pos > oldEntryLen || (hasReplacedAtLeastOne && end-pos == oldEntryLen) {
			// The existing frame is shorter than the new frame. Replace it.
			delete(s.queue, pos)
			pos += oldEntryLen
			hasReplacedAtLeastOne = true
			if oldEntry.DoneFrame != nil || oldEntry.DoneCb != nil {
				releaseFrameSorterEntry(oldEntry.DoneFrame, oldEntry.DoneCb)
			}
		} else {
			if !hasReplacedAtLeastOne {
				return errDuplicateStreamData
			}
			// The existing frame is longer than the new frame.
			// Cut the new frame such that the end aligns with the start of the existing frame.
			data = data[:pos-start]
			end = pos
			wasCut = true
			break
		}
	}

	if !startsInGap && !hasReplacedAtLeastOne {
		// cut the frame, such that it starts at the start of the gap
		data = data[startGap.Start-start:]
		start = startGap.Start
		wasCut = true
	}
	if start <= startGap.Start {
		if end >= startGap.End {
			// The frame covers the whole startGap. Delete the gap.
			s.gapTree.Delete(startGap)
		} else {
			s.gapTree.Delete(startGap)
			startGap.Start = end
			// Re-insert the gap, but with the new start.
			s.gapTree.Insert(startGap)
		}
	} else if !hasReplacedAtLeastOne {
		s.gapTree.Delete(startGap)
		startGap.End = start
		// Re-insert the gap, but with the new end.
		s.gapTree.Insert(startGap)
		adjustedStartGapEnd = true
	}

	if !startGapEqualsEndGap {
		s.deleteConsecutive(startGapEnd)
		for _, g := range gaps[1:] {
			if g.End >= endGapStart {
				break
			}
			s.deleteConsecutive(g.End)
			s.gapTree.Delete(g)
		}
	}

	if !endsInGap && start != endGapEnd && end > endGapEnd {
		// cut the frame, such that it ends at the end of the gap
		data = data[:endGapEnd-start]
		end = endGapEnd
		wasCut = true
	}
	if end == endGapEnd {
		if !startGapEqualsEndGap {
			// The frame covers the whole endGap. Delete the gap.
			s.gapTree.Delete(endGap)
		}
	} else {
		if startGapEqualsEndGap && adjustedStartGapEnd {
			// The frame split the existing gap into two.
			s.gapTree.Insert(utils.ByteInterval{Start: end, End: startGapEnd})
		} else if !startGapEqualsEndGap {
			s.gapTree.Delete(endGap)
			endGap.Start = end
			// Re-insert the gap, but with the new start.
			s.gapTree.Insert(endGap)
		}
	}

	if wasCut && len(data) < protocol.MinStreamFrameBufferSize {
		newData := make([]byte, len(data))
		copy(newData, data)
		data = newData
		releaseFrameSorterEntry(doneFrame, doneCb)
		doneFrame = nil
		doneCb = nil
	}

	if s.gapTree.Len() > protocol.MaxStreamFrameSorterGaps {
		return errors.New("too many gaps in received data")
	}

	// Re-enter the O(1) in-order fast path once all out-of-order gaps have healed.
	if s.gapTree.Len() == 1 {
		if head := s.gapTree.Head(); head != nil && head.End == protocol.MaxByteCount {
			s.nextOffset = head.Start
			s.gapTree.Delete(*head)
			s.inOrder = true
		}
	}

	s.queue[start] = frameSorterEntry{Data: data, DoneFrame: doneFrame, DoneCb: doneCb}
	return nil
}

// deleteConsecutive deletes consecutive frames from the queue, starting at pos
func (s *frameSorter) deleteConsecutive(pos protocol.ByteCount) {
	for {
		oldEntry, ok := s.queue[pos]
		if !ok {
			break
		}
		oldEntryLen := protocol.ByteCount(len(oldEntry.Data))
		delete(s.queue, pos)
		releaseFrameSorterEntry(oldEntry.DoneFrame, oldEntry.DoneCb)
		pos += oldEntryLen
	}
}

func (s *frameSorter) Pop() (protocol.ByteCount, []byte, func()) {
	offset, data, doneFrame, doneCb := s.PopEntry()
	if doneFrame != nil && doneCb == nil {
		return offset, data, doneFrame.PutBack
	}
	return offset, data, doneCb
}

func (s *frameSorter) PopEntry() (protocol.ByteCount, []byte, *wire.StreamFrame, func()) {
	entry, ok := s.queue[s.readPos]
	if !ok {
		return s.readPos, nil, nil, nil
	}
	delete(s.queue, s.readPos)
	offset := s.readPos
	s.readPos += protocol.ByteCount(len(entry.Data))
	return offset, entry.Data, entry.DoneFrame, entry.DoneCb
}

// HasMoreData says if there is any more data queued at *any* offset.
func (s *frameSorter) HasMoreData() bool {
	return len(s.queue) > 0
}

var errTooLittleData = errors.New("too little data")

// Peek copies len(p) consecutive bytes starting at offset into p, without removing them.
// It is only possible to peek from an offset where a frame starts.
//
// If there isn't enough consecutive data available, errTooLittleData is returned.
func (s *frameSorter) Peek(offset protocol.ByteCount, p []byte) error {
	if len(p) == 0 {
		return nil
	}

	// first, check if we have enough consecutive data available
	pos := offset
	remaining := len(p)
	for remaining > 0 {
		entry, ok := s.queue[pos]
		if !ok {
			return errTooLittleData
		}
		entryLen := len(entry.Data)
		if remaining <= entryLen {
			break // enough data available
		}
		remaining -= entryLen
		pos += protocol.ByteCount(entryLen)
	}

	pos = offset
	var copied int
	for copied < len(p) {
		entry := s.queue[pos] // the entry is guaranteed to exist from the check above
		copied += copy(p[copied:], entry.Data)
		pos += protocol.ByteCount(len(entry.Data))
	}
	return nil
}
