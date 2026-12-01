package transport

import (
	"bufio"
	"encoding/binary"

	"github.com/ackwrap/acktier/pkg/protocol"
)

// peekStreamFrames waits for the first length-prefixed frame, then borrows any
// additional complete frames already buffered in the authenticated 256 KiB
// stream reader. The caller must discard consumed bytes only after the batch
// handler has returned.
func peekStreamFrames(r *bufio.Reader, frames [][]byte) (count, consumed int, err error) {
	hdr, err := r.Peek(2)
	if err != nil {
		return 0, 0, err
	}
	size := int(binary.BigEndian.Uint16(hdr))
	if size == 0 {
		return 0, 0, protocol.ErrShortPacket
	}
	if _, err := r.Peek(2 + size); err != nil {
		return 0, 0, err
	}

	buf, _ := r.Peek(r.Buffered())
	for count < len(frames) && len(buf)-consumed >= 2 {
		size := int(binary.BigEndian.Uint16(buf[consumed:]))
		start := consumed + 2
		end := start + size
		if size == 0 || end > len(buf) {
			break
		}
		frames[count] = buf[start:end:end]
		count++
		consumed = end
	}
	return count, consumed, nil
}
