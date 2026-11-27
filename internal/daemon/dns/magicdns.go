package dns

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/ackwrap/acktier/pkg/types"
)

var (
	MagicDNSIPv4 = netip.MustParseAddr("100.100.100.100")
	MagicDNSIPv6 = netip.MustParseAddr("fd7a:115c:a1e0::53")
)

type hostRecord struct {
	fqdn string
	ipv4 netip.Addr
	ipv6 netip.Addr
}

// Resolver serves MagicDNS A, AAAA, and PTR records on 100.100.100.100 and optionally forwards external queries.
type Resolver struct {
	mu          sync.RWMutex
	enabled     bool
	suffix      string // lowercase without leading/trailing dot, e.g. "ack.internal"
	nameservers []string
	byName      map[string]hostRecord // shortname and fqdn (without trailing dot) -> record
	byIP        map[netip.Addr]string // IP -> fqdn with trailing dot
}

func NewResolver() *Resolver {
	return &Resolver{
		enabled: true,
		suffix:  "ack.internal",
		byName:  make(map[string]hostRecord),
		byIP:    make(map[netip.Addr]string),
	}
}

// UpdateNetMap refreshes MagicDNS host tables from the latest NetMap.
func (r *Resolver) UpdateNetMap(nm types.NetMap) {
	sfx := strings.Trim(strings.ToLower(strings.TrimSpace(nm.DNS.MagicDNSSuffix)), ".")
	if sfx == "" {
		sfx = "ack.internal"
	}

	byName := make(map[string]hostRecord, len(nm.Peers)*2+2)
	byIP := make(map[netip.Addr]string, len(nm.Peers)*2+2)

	addNode := func(n types.PeerNode) {
		short := strings.ToLower(strings.TrimSpace(n.Name))
		if short == "" {
			return
		}
		fqdnNoDot := short + "." + sfx
		fqdnDot := fqdnNoDot + "."
		rec := hostRecord{
			fqdn: fqdnDot,
			ipv4: n.IPv4,
			ipv6: n.IPv6,
		}
		// Only register server-assigned unique Node.Name (never untrusted self-reported Hostname),
		// and refuse overwriting existing entries as defense-in-depth.
		if _, exists := byName[short]; !exists {
			byName[short] = rec
		}
		if _, exists := byName[fqdnNoDot]; !exists {
			byName[fqdnNoDot] = rec
		}
		if n.IPv4.IsValid() {
			byIP[n.IPv4] = fqdnDot
		}
		if n.IPv6.IsValid() {
			byIP[n.IPv6] = fqdnDot
		}
	}

	addNode(nm.Self)
	for _, p := range nm.Peers {
		addNode(p)
	}

	r.mu.Lock()
	r.enabled = nm.DNS.EnableMagicDNS
	r.suffix = sfx
	r.nameservers = append([]string(nil), nm.DNS.Nameservers...)
	r.byName = byName
	r.byIP = byIP
	r.mu.Unlock()
}

// LookupHost resolves a node name or FQDN directly for CLI (`acktier dns lookup`) and LocalAPI.
func (r *Resolver) LookupHost(name string) (ipv4, ipv6 netip.Addr, fqdn string, ok bool) {
	key := strings.Trim(strings.ToLower(strings.TrimSpace(name)), ".")
	r.mu.RLock()
	rec, exists := r.byName[key]
	r.mu.RUnlock()
	if !exists {
		return netip.Addr{}, netip.Addr{}, "", false
	}
	return rec.ipv4, rec.ipv6, strings.TrimSuffix(rec.fqdn, "."), true
}

// Resolve keeps overlay names authoritative. When forward is set it is the
// only path for other names, even if the exit is temporarily unavailable.
func (r *Resolver) Resolve(ctx context.Context, queryBytes []byte, forward ForwardQuery) ([]byte, error) {
	hdr, q, err := parseQuery(queryBytes)
	if err != nil {
		return nil, err
	}

	qNameLower := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")

	r.mu.RLock()
	enabled := r.enabled
	sfx := r.suffix
	rec, foundHost := r.byName[qNameLower]
	upstreams := append([]string(nil), r.nameservers...)
	var ptrTarget string
	isPTR := q.Type == dnsmessage.TypePTR
	if isPTR {
		if ip, ok := parseReverseArpaIPv4(qNameLower); ok {
			ptrTarget = r.byIP[ip]
		}
	}
	r.mu.RUnlock()

	if enabled {
		if isPTR && ptrTarget != "" {
			return buildPTRResponse(hdr.ID, q, ptrTarget)
		}
		if foundHost {
			return buildHostResponse(hdr.ID, q, rec)
		}
		// Authoritative NXDOMAIN for unknown names inside our MagicDNS suffix or single-label names
		if qNameLower == sfx || strings.HasSuffix(qNameLower, "."+sfx) || (forward == nil && !strings.Contains(qNameLower, ".")) {
			return buildEmptyResponse(hdr.ID, q, dnsmessage.RCodeNameError)
		}
	}
	if forward != nil {
		if response, err := forward(ctx, queryBytes); err == nil {
			return response, nil
		}
		return buildEmptyResponse(hdr.ID, q, dnsmessage.RCodeServerFailure)
	}
	if len(upstreams) != 0 {
		if response, err := Exchange(ctx, queryBytes, upstreams, nil); err == nil {
			return response, nil
		}
		return buildEmptyResponse(hdr.ID, q, dnsmessage.RCodeServerFailure)
	}
	return buildEmptyResponse(hdr.ID, q, dnsmessage.RCodeNameError)
}

func buildHostResponse(id uint16, q dnsmessage.Question, rec hostRecord) ([]byte, error) {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 id,
		Response:           true,
		Authoritative:      true,
		RecursionAvailable: true,
		RCode:              dnsmessage.RCodeSuccess,
	})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(q); err != nil {
		return nil, err
	}
	if err := b.StartAnswers(); err != nil {
		return nil, err
	}
	resHdr := dnsmessage.ResourceHeader{
		Name:  q.Name,
		Class: dnsmessage.ClassINET,
		TTL:   60,
	}
	switch q.Type {
	case dnsmessage.TypeA:
		if rec.ipv4.IsValid() {
			resHdr.Type = dnsmessage.TypeA
			_ = b.AResource(resHdr, dnsmessage.AResource{A: rec.ipv4.As4()})
		}
	case dnsmessage.TypeAAAA:
		if rec.ipv6.IsValid() {
			resHdr.Type = dnsmessage.TypeAAAA
			_ = b.AAAAResource(resHdr, dnsmessage.AAAAResource{AAAA: rec.ipv6.As16()})
		}
	}
	return b.Finish()
}

func buildPTRResponse(id uint16, q dnsmessage.Question, ptrFQDN string) ([]byte, error) {
	targetName, err := dnsmessage.NewName(ptrFQDN)
	if err != nil {
		return nil, fmt.Errorf("invalid ptr target %q: %w", ptrFQDN, err)
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 id,
		Response:           true,
		Authoritative:      true,
		RecursionAvailable: true,
		RCode:              dnsmessage.RCodeSuccess,
	})
	_ = b.StartQuestions()
	_ = b.Question(q)
	_ = b.StartAnswers()
	_ = b.PTRResource(dnsmessage.ResourceHeader{
		Name:  q.Name,
		Type:  dnsmessage.TypePTR,
		Class: dnsmessage.ClassINET,
		TTL:   60,
	}, dnsmessage.PTRResource{PTR: targetName})
	return b.Finish()
}

func buildEmptyResponse(id uint16, q dnsmessage.Question, rcode dnsmessage.RCode) ([]byte, error) {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 id,
		Response:           true,
		Authoritative:      true,
		RecursionAvailable: true,
		RCode:              rcode,
	})
	_ = b.StartQuestions()
	_ = b.Question(q)
	return b.Finish()
}

func parseReverseArpaIPv4(qNameLower string) (netip.Addr, bool) {
	const sfx = ".in-addr.arpa"
	if !strings.HasSuffix(qNameLower, sfx) {
		return netip.Addr{}, false
	}
	parts := strings.Split(strings.TrimSuffix(qNameLower, sfx), ".")
	if len(parts) != 4 {
		return netip.Addr{}, false
	}
	ipStr := fmt.Sprintf("%s.%s.%s.%s", parts[3], parts[2], parts[1], parts[0])
	ip, err := netip.ParseAddr(ipStr)
	return ip, err == nil
}
