package transport

import (
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"slices"

	"github.com/ackwrap/acktier/third_party/quic-go/quicvarint"
)

// Hysteria 2 TCP-over-QUIC framing:
// https://v2.hysteria.network/docs/developers/Protocol/
const (
	hy2TCPRequest = 0x401
	hy2MaxText    = 2048 // Address or status message.
	hy2MaxPadding = 4096
)

func writeHY2Request(w io.Writer, target string) error {
	frame := quicvarint.Append(nil, hy2TCPRequest)
	frame = appendHY2Text(frame, target)
	return writeHY2Frame(w, appendHY2FramePadding(frame, 64, 512))
}

func readHY2Request(r io.Reader) (string, error) {
	vr := quicvarint.NewReader(r)
	frame, err := quicvarint.Read(vr)
	if err != nil {
		return "", err
	}
	if frame != hy2TCPRequest {
		return "", errors.New("invalid HY2 request type")
	}
	target, err := readHY2Text(vr)
	if err != nil {
		return "", err
	}
	if target == "" {
		return "", errors.New("empty HY2 request address")
	}
	return target, skipHY2Padding(vr)
}

func writeHY2Response(w io.Writer, status byte, msg string) error {
	frame := appendHY2Text([]byte{status}, msg)
	return writeHY2Frame(w, appendHY2FramePadding(frame, 128, 1024))
}

func readHY2Response(r io.Reader) error {
	vr := quicvarint.NewReader(r)
	status, err := vr.ReadByte()
	if err != nil {
		return err
	}
	msg, err := readHY2Text(vr)
	if err != nil {
		return err
	}
	if err := skipHY2Padding(vr); err != nil {
		return err
	}
	if status != 0 {
		return fmt.Errorf("HY2 peer rejected stream (status %d): %s", status, msg)
	}
	return nil
}

func appendHY2Text(dst []byte, text string) []byte {
	dst = quicvarint.Append(dst, uint64(len(text)))
	return append(dst, text...)
}

func readHY2Text(r quicvarint.Reader) (string, error) {
	n, err := quicvarint.Read(r)
	if err != nil {
		return "", err
	}
	if n > hy2MaxText {
		return "", errors.New("HY2 text too long")
	}
	text := make([]byte, n)
	_, err = io.ReadFull(r, text)
	return string(text), err
}

func skipHY2Padding(r quicvarint.Reader) error {
	n, err := quicvarint.Read(r)
	if err != nil {
		return err
	}
	if n > hy2MaxPadding {
		return errors.New("HY2 padding too long")
	}
	_, err = io.CopyN(io.Discard, r, int64(n))
	return err
}

func appendHY2FramePadding(dst []byte, minLen, maxLen int) []byte {
	n := minLen + rand.IntN(maxLen-minLen)
	return fillHY2Padding(quicvarint.Append(dst, uint64(n)), n)
}

func appendHY2Padding(dst []byte, minLen, maxLen int) []byte {
	return fillHY2Padding(dst, minLen+rand.IntN(maxLen-minLen))
}

func fillHY2Padding(dst []byte, n int) []byte {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	dst = slices.Grow(dst, n)
	start := len(dst)
	dst = dst[:start+n]
	out := dst[start:]
	var r uint64
	var rem int
	for i := range out {
		if rem == 0 {
			r = rand.Uint64()
			rem = 10 // 62^10 < 2^60 < 2^64
		}
		out[i] = alphabet[r%62]
		r /= 62
		rem--
	}
	return dst
}

func writeHY2Frame(w io.Writer, frame []byte) error {
	n, err := w.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}
