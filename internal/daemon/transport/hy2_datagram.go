package transport

import (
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

func (tc *tcpPeerConn) writeDataBatch(ctx context.Context, packets [][]byte) (int, error) {
	s := tc.hy2Data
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
			n, err := tc.sendStreamBatch(ctx, packets[start:i])
			if err != nil {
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
			if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
				_ = tc.conn.Close()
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
	var packets [128][]byte
	for {
		n, err := conn.ReceiveDatagramBatch(conn.Context(), packets[:])
		if err != nil {
			return
		}
		batch := packets[:0]
		if tc.authenticated.Load() {
			for _, p := range packets[:n] {
				if protocol.CarriesIPData(p) {
					batch = append(batch, p)
				}
			}
		}
		if len(batch) == 0 {
			clear(packets[:n])
			continue
		}
		if now := time.Now(); now.After(renew) {
			_ = tc.conn.SetReadDeadline(now.Add(tcpIdleReadTimeout))
			renew = now.Add(15 * time.Second)
		}
		if handler := d.batchHandler.Load(); handler != nil {
			(*handler)(batch, ep, tc.id)
		} else if d.onRecv != nil {
			for _, p := range batch {
				d.onRecv(p, ep)
			}
		}
		clear(packets[:n])
	}
}
