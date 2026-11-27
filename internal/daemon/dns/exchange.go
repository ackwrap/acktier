package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	QueryTimeout = 4 * time.Second
	maxDNSWire   = 65535
)

type ForwardQuery func(context.Context, []byte) ([]byte, error)
type dialContext func(context.Context, string, string) (net.Conn, error)

func parseQuery(query []byte) (dnsmessage.Header, dnsmessage.Question, error) {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil || h.Response || h.OpCode != 0 {
		return h, dnsmessage.Question{}, errors.New("invalid DNS query header")
	}
	q, err := p.Question()
	if err != nil {
		return h, q, err
	}
	if _, err := p.Question(); err != dnsmessage.ErrSectionDone {
		return h, q, errors.New("expected one DNS question")
	}
	return h, q, nil
}

func ValidQuery(query []byte) bool {
	_, _, err := parseQuery(query)
	return err == nil
}

func ValidResponse(query, reply []byte) bool {
	orig, question, err := parseQuery(query)
	if err != nil {
		return false
	}
	var p dnsmessage.Parser
	h, err := p.Start(reply)
	if err != nil || !h.Response || h.ID != orig.ID || h.OpCode != orig.OpCode {
		return false
	}
	answerQuestion, err := p.Question()
	return err == nil && answerQuestion.Type == question.Type && answerQuestion.Class == question.Class &&
		strings.EqualFold(answerQuestion.Name.String(), question.Name.String())
}

// Exchange forwards the original DNS message to a fixed, locally configured
// resolver. Truncated UDP responses fall back to the same resolver over TCP.
func Exchange(ctx context.Context, query []byte, upstreams []string, dial dialContext) ([]byte, error) {
	if !ValidQuery(query) || len(query) > maxDNSWire {
		return nil, errors.New("invalid DNS query")
	}
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	for _, ns := range upstreams {
		if ip, err := netip.ParseAddr(ns); err == nil {
			ns = netip.AddrPortFrom(ip, 53).String()
		} else if _, _, err := net.SplitHostPort(ns); err != nil {
			ns = net.JoinHostPort(ns, "53")
		}
		attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
		reply, err := exchangeOn(attempt, "udp", ns, query, dial)
		cancel()
		if err == nil && reply[2]&0x02 != 0 {
			attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
			reply, err = exchangeOn(attempt, "tcp", ns, query, dial)
			cancel()
		}
		if err == nil {
			return reply, nil
		}
	}
	return nil, errors.New("no DNS upstream completed the query")
}

func exchangeOn(ctx context.Context, network, ns string, query []byte, dial dialContext) ([]byte, error) {
	conn, err := dial(ctx, network, ns)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	var reply []byte
	if network == "tcp" {
		err = writeTCPMessage(conn, query)
		if err == nil {
			reply, err = readTCPMessage(conn)
		}
	} else {
		if _, err = conn.Write(query); err == nil {
			buf := make([]byte, maxDNSWire)
			var n int
			n, err = conn.Read(buf)
			reply = buf[:n]
		}
	}
	if err != nil {
		return nil, err
	}
	if !ValidResponse(query, reply) {
		return nil, errors.New("DNS upstream response did not match the query")
	}
	return reply, nil
}

// ServeTCP handles the length-prefixed DNS messages on one local MagicDNS
// connection, allowing clients to retry a truncated UDP response.
func ServeTCP(ctx context.Context, conn net.Conn, resolve ForwardQuery) {
	defer conn.Close()
	for ctx.Err() == nil {
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
		query, err := readTCPMessage(conn)
		if err != nil {
			return
		}
		attempt, cancel := context.WithTimeout(ctx, QueryTimeout)
		reply, err := resolve(attempt, query)
		cancel()
		if err != nil || writeTCPMessage(conn, reply) != nil {
			return
		}
	}
}

func readTCPMessage(r io.Reader) ([]byte, error) {
	var length [2]byte
	if _, err := io.ReadFull(r, length[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(length[:]))
	_, err := io.ReadFull(r, b)
	return b, err
}

func writeTCPMessage(w io.Writer, msg []byte) error {
	if len(msg) > maxDNSWire {
		return errors.New("oversized DNS response")
	}
	b := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(msg)), uint16(len(msg)))
	_, err := w.Write(append(b, msg...))
	return err
}

func FitUDP(query, reply []byte, mtuBudget int) []byte {
	var p dnsmessage.Parser
	_, _ = p.Start(query)
	_ = p.SkipAllQuestions()
	_ = p.SkipAllAnswers()
	_ = p.SkipAllAuthorities()
	clientMax := 512
	for {
		h, err := p.AdditionalHeader()
		if err != nil {
			break
		}
		if h.Type == dnsmessage.TypeOPT {
			clientMax = max(clientMax, int(h.Class))
		}
		if err := p.SkipAdditional(); err != nil {
			break
		}
	}
	if len(reply) <= min(clientMax, mtuBudget) {
		return reply
	}
	h, q, err := parseQuery(query)
	if err != nil {
		return nil
	}
	var responseParser dnsmessage.Parser
	response, err := responseParser.Start(reply)
	if err != nil {
		return nil
	}
	response.ID, response.Truncated = h.ID, true
	b := dnsmessage.NewBuilder(nil, response)
	_ = b.StartQuestions()
	_ = b.Question(q)
	wire, _ := b.Finish()
	return wire
}
