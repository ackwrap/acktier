package transport

import (
	"bytes"
	"testing"

	"github.com/ackwrap/acktier/third_party/quic-go/quicvarint"
)

func TestHY2RequestBounds(t *testing.T) {
	request := quicvarint.Append(nil, hy2TCPRequest)
	withTarget := appendHY2Text(bytes.Clone(request), peerCarrierService)
	for _, tc := range []struct {
		name  string
		frame []byte
	}{
		{"wrong type", []byte{1}},
		{"empty address", append(bytes.Clone(request), 0, 0)},
		{"oversized address", quicvarint.Append(bytes.Clone(request), hy2MaxText+1)},
		{"oversized padding", quicvarint.Append(bytes.Clone(withTarget), hy2MaxPadding+1)},
		{"truncated padding", append(bytes.Clone(withTarget), 2, 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := readHY2Request(bytes.NewReader(tc.frame)); err == nil {
				t.Fatal("accepted an invalid HY2 request")
			}
		})
	}
}
