package transport

import (
	"crypto/md5"
	"encoding/hex"
	"errors"
	"io"
	"math/rand/v2"
	"strconv"
	"strings"
)

// These record sizes are the default values published in the AnyTLS wire spec.
const anyTLSDefaultPaddingSpec = `stop=8
0=30-30
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000`

const anyTLSMaxRecord = 16 << 10 // Maximum plaintext in one TLS record.

type anyTLSPadding struct {
	digest  string // MD5 identifies the negotiated scheme; it is not authentication.
	stop    uint64
	records map[uint64][]anyTLSPaddingStep
}

type anyTLSPaddingStep struct {
	check bool
	low   int
	high  int
}

func (s anyTLSPaddingStep) size() int {
	return s.low + rand.IntN(s.high-s.low+1)
}

var defaultAnyTLSPadding = func() *anyTLSPadding {
	plan, err := parseAnyTLSPadding([]byte(anyTLSDefaultPaddingSpec))
	if err != nil {
		panic(err)
	}
	return plan
}()

func parseAnyTLSPadding(data []byte) (*anyTLSPadding, error) {
	sum := md5.Sum(data)
	plan := &anyTLSPadding{digest: hex.EncodeToString(sum[:]), records: make(map[uint64][]anyTLSPaddingStep)}
	invalid := errors.New("invalid AnyTLS padding scheme")
	haveStop := false
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, invalid
		}
		if key == "stop" {
			stop, err := strconv.ParseUint(value, 10, 16)
			if haveStop || err != nil {
				return nil, invalid
			}
			plan.stop, haveStop = stop, true
			continue
		}
		record, err := strconv.ParseUint(key, 10, 16)
		if err != nil || plan.records[record] != nil {
			return nil, invalid
		}
		steps, err := parseAnyTLSPaddingSteps(value)
		if err != nil {
			return nil, err
		}
		if record == 0 && (len(steps) != 1 || steps[0].check || steps[0].high > anyTLSMaxRecord-anyTLSAuthSize) {
			return nil, invalid
		}
		plan.records[record] = steps
	}
	if !haveStop {
		return nil, invalid
	}
	return plan, nil
}

func parseAnyTLSPaddingSteps(value string) ([]anyTLSPaddingStep, error) {
	var steps []anyTLSPaddingStep
	maxBytes := 0
	for token := range strings.SplitSeq(value, ",") {
		token = strings.TrimSpace(token)
		if token == "c" {
			steps = append(steps, anyTLSPaddingStep{check: true})
			continue
		}
		start, end, ok := strings.Cut(token, "-")
		low, lowErr := strconv.Atoi(start)
		high, highErr := strconv.Atoi(end)
		if !ok || lowErr != nil || highErr != nil || low < 0 || high < low || high > anyTLSMaxRecord {
			return nil, errors.New("invalid AnyTLS padding range")
		}
		maxBytes += high
		if maxBytes > anyTLSMaxPayload {
			return nil, errors.New("AnyTLS padding record budget exceeded")
		}
		steps = append(steps, anyTLSPaddingStep{low: low, high: high})
	}
	return steps, nil
}

// The return count only covers bytes of data, excluding inserted waste frames.
func writeAnyTLSPadded(w io.Writer, data []byte, steps []anyTLSPaddingStep) (int, error) {
	if len(steps) == 0 {
		return writeAnyTLSRecord(w, data)
	}
	written := 0
	var bp *[]byte
	defer func() {
		if bp != nil {
			putAnyTLSWriteBuf(bp)
		}
	}()
	for _, step := range steps {
		if step.check {
			if len(data) == 0 {
				return written, nil
			}
			continue
		}
		target := step.size()
		payload := min(target, len(data))
		record := data[:payload]
		if extra := target - payload; extra >= anyTLSHeaderSize {
			if bp == nil || cap(*bp) < target {
				if bp != nil {
					putAnyTLSWriteBuf(bp)
				}
				bp = getAnyTLSWriteBuf(target)
			}
			record = (*bp)[:target]
			copy(record, data[:payload])
			putAnyTLSHeader(record[payload:], anyTLSWaste, 0, extra-anyTLSHeaderSize)
			// Zero waste payload bytes so pooled buffer data never leaks on the wire.
			clear(record[payload+anyTLSHeaderSize : target])
		}
		n, err := writeAnyTLSRecord(w, record)
		written += min(n, payload)
		if err != nil {
			return written, err
		}
		data = data[payload:]
	}
	n, err := writeAnyTLSRecord(w, data)
	return written + n, err
}
