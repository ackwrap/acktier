package control

import (
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/filter"
	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/types"
)

const accessPreviewPageSize = 20

type accessDecision struct {
	Action   types.FilterAction `json:"action"`
	Rule     int                `json:"rule,omitempty"`
	Compiled int                `json:"compiled,omitempty"`
}

type accessTarget struct {
	Name string     `json:"name,omitempty"`
	IP   netip.Addr `json:"ip"`
}

type accessResult struct {
	accessTarget
	Published *accessDecision `json:"published,omitempty"`
	Draft     *accessDecision `json:"draft,omitempty"`
}

func previewLiteral(raw string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(strings.TrimSpace(raw))
	return ip, err == nil && ip.Zone() == "" && !ip.Is4In6()
}

func previewPacket(src netip.Addr, protocol string, port uint16) (pktutil.ParsedPacket, bool) {
	pkt := pktutil.ParsedPacket{Version: 4, SrcIP: src}
	if src.Is6() {
		pkt.Version = 6
	}
	switch protocol {
	case "tcp":
		pkt.Proto, pkt.DstPort = pktutil.ProtoTCP, port
		return pkt, port != 0
	case "udp":
		pkt.Proto, pkt.DstPort = pktutil.ProtoUDP, port
		return pkt, port != 0
	case "icmp":
		pkt.Proto = pktutil.ProtoICMPv4
		if src.Is6() {
			pkt.Proto = pktutil.ProtoICMPv6
		}
	case "gre":
		pkt.Proto = pktutil.ProtoGRE
	default:
		return pkt, false
	}
	return pkt, port == 0
}

func isTerminalDeny(r types.FilterRule) bool {
	deny := owner.DenyAll()
	return r.Action == deny.Action && r.IPProto == deny.IPProto && r.DstPortStart == deny.DstPortStart &&
		r.DstPortEnd == deny.DstPortEnd && slices.Equal(r.SrcPrefixes, deny.SrcPrefixes) && slices.Equal(r.DstPrefixes, deny.DstPrefixes)
}

func matchAccess(rules []types.FilterRule, origins []int, pkt pktutil.ParsedPacket) *accessDecision {
	i := filter.FirstMatch(rules, pkt)
	if i < 0 || (i == len(rules)-1 && isTerminalDeny(rules[i])) {
		return &accessDecision{Action: types.FilterDrop}
	}
	decision := &accessDecision{Action: rules[i].Action, Compiled: i + 1}
	if i < len(origins) {
		decision.Rule = origins[i]
	}
	return decision
}

func (a *webAdmin) previewAccess(w http.ResponseWriter, r *http.Request, _ webSession) {
	rt := a.server.runtimeFromRequest(r)
	var req struct {
		Source      string        `json:"source"`
		Destination string        `json:"destination"`
		Protocol    string        `json:"protocol"`
		Port        uint16        `json:"port"`
		Page        int           `json:"page"`
		Policy      *owner.Policy `json:"policy,omitempty"`
	}
	if err := readStrict(w, r, adminPolicyLimit, &req); err != nil {
		apiError(w, http.StatusBadRequest, "bad_preview", "访问预览参数无效。")
		return
	}
	src, valid := previewLiteral(req.Source)
	if !valid {
		apiError(w, http.StatusBadRequest, "bad_source", "来源必须是 IPv4 或 IPv6 地址。")
		return
	}
	pkt, valid := previewPacket(src, req.Protocol, req.Port)
	if !valid {
		apiError(w, http.StatusBadRequest, "bad_flow", "请使用 TCP、UDP、ICMP 或 GRE；TCP 和 UDP 需要有效的目标端口。")
		return
	}
	var dst netip.Addr
	if strings.TrimSpace(req.Destination) != "" {
		dst, valid = previewLiteral(req.Destination)
		if !valid || dst.Is4() != src.Is4() {
			apiError(w, http.StatusBadRequest, "bad_destination", "目标必须是与来源同地址族的 IP 地址。")
			return
		}
	}

	_, published, _ := rt.store.OwnerTopology()
	var pubOrigins []int
	if published != nil {
		if pol, ok := rt.resolveActivePolicy(published); ok {
			if _, srcRules, err := pol.Preview(); err == nil {
				pubOrigins = srcRules
			}
		}
	}
	var draft *owner.Snapshot
	var origins []int
	var members []owner.Member
	if req.Policy != nil {
		if published != nil && req.Policy.Overlay == (types.Overlay{}) {
			req.Policy.Overlay = published.Snapshot.Overlay
		}
		snap, sourceRules, err := req.Policy.Preview()
		if err != nil {
			apiError(w, http.StatusBadRequest, "invalid_policy", friendlyPolicyError(err))
			return
		}
		draft, origins, members = &snap, sourceRules, snap.Members
	} else if id := r.PathValue("id"); id != "" {
		saved, ok := a.draftAtRevision(w, r)
		if !ok {
			return
		}
		snap, sourceRules, err := saved.Policy.Preview()
		if err != nil {
			apiError(w, http.StatusBadRequest, "invalid_policy", friendlyPolicyError(err))
			return
		}
		draft, origins, members = &snap, sourceRules, snap.Members
	} else if published == nil {
		apiError(w, http.StatusConflict, "no_publication", "尚未发布签名授权。")
		return
	} else {
		members = published.Snapshot.Members
	}

	targets := make([]accessTarget, 0, len(members))
	if dst.IsValid() {
		targets = append(targets, accessTarget{IP: dst})
	} else {
		for _, member := range members {
			ip := member.IPv4
			if src.Is6() {
				ip = member.IPv6
			}
			if ip.IsValid() && ip != src {
				targets = append(targets, accessTarget{Name: member.Name, IP: ip})
			}
		}
	}
	lastPage := max(1, (len(targets)+accessPreviewPageSize-1)/accessPreviewPageSize)
	page := min(max(req.Page, 1), lastPage)
	start := (page - 1) * accessPreviewPageSize
	end := min(start+accessPreviewPageSize, len(targets))
	items := make([]accessResult, 0, end-start)
	for _, target := range targets[start:end] {
		pkt.DstIP = target.IP
		item := accessResult{accessTarget: target}
		if published != nil {
			item.Published = matchAccess(published.Snapshot.PacketFilter, pubOrigins, pkt)
		}
		if draft != nil {
			item.Draft = matchAccess(draft.PacketFilter, origins, pkt)
		}
		items = append(items, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items, "total": len(targets), "page": page, "pages": lastPage,
		"hasPublished": published != nil, "publishedExpired": published != nil && !time.Now().Before(published.Snapshot.ExpiresAt),
	})
}
