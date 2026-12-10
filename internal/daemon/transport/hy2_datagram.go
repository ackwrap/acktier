package transport

import (
	"bufio"
	"context"
	"errors"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
	"github.com/ackwrap/acktier/third_party/quic-go"
)

// DatagramPayloadLimit reports the current PMTUD limit for the negotiated
// peer session. Zero means it is not an active datagram carrier.
func (d *HY2Driver) DatagramPayloadLimit(addr string) int {
	d.mu.RLock()
	tc := d.conns[addr]
	d.mu.RUnlock()
	if tc == nil || tc.hy2Data == nil {
		return 0
	}
	return int(tc.hy2Data.conn.MaxDatagramPayloadSize())
}

func (s *hy2StreamConn) writeDataBatch(ctx context.Context, writer *bufio.Writer, packets [][]byte) (int, error) {
	limit := int(s.conn.MaxDatagramPayloadSize())
	if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > 5*time.Second {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	eligible := protocol.CarriesIPData
	if !s.flowHints {
		eligible = protocol.LegacyDatagramEligible
	}
	for i := 0; i < len(packets); {
		start := i
		for i < len(packets) && (len(packets[i]) > limit || !eligible(packets[i])) {
			i++
		}
		if start < i {
			n, err := protocol.WriteFrames(writer, packets[start:i])
			if err != nil {
				if err != protocol.ErrFrameTooLarge {
					_ = closeHY2Session(s.conn) // possible partial stream frame
				}
				return start + n, err
			}
		}
		if i == len(packets) {
			break
		}
		err := s.conn.SendDatagramContext(ctx, packets[i])
		if err != nil {
			var tooLarge *quic.DatagramTooLargeError
			if errors.As(err, &tooLarge) {
				limit = int(tooLarge.MaxDatagramPayloadSize)
				continue // Not queued: retry on this session's reliable stream.
			}
			return i, err
		}
		i++
	}
	return len(packets), nil
}

func (d *TCPDriver) readHY2Datagrams(tc *tcpPeerConn, ep types.Endpoint) {
	conn := tc.hy2Data.conn
	var renew time.Time
	for {
		p, err := conn.ReceiveDatagram(conn.Context())
		if err != nil {
			return
		}
		if !tc.authenticated.Load() || !protocol.CarriesIPData(p) {
			continue
		}
		if now := time.Now(); now.After(renew) {
			_ = tc.conn.SetReadDeadline(now.Add(tcpIdleReadTimeout))
			renew = now.Add(15 * time.Second)
		}
		if handler := d.batchHandler.Load(); handler != nil {
			(*handler)([][]byte{p}, ep, tc.id)
		} else if d.onRecv != nil {
			d.onRecv(p, ep)
		}
	}
}
