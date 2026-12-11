package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/exitupstream"
	"github.com/ackwrap/acktier/internal/daemon/kernelforward"
	"github.com/ackwrap/acktier/internal/daemon/nat"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

// PeerStatus summarizes live connectivity and traffic telemetry for CLI / GUI display.
type PeerStatus struct {
	ID              types.NodeID         `json:"id"`
	Name            string               `json:"name"`
	Hostname        string               `json:"hostname"`
	OS              string               `json:"os"`
	NodeKey         string               `json:"nodeKey"`
	NodePublicKey   string               `json:"nodePublicKey"`
	PeerTransport   string               `json:"peerTransport"`
	PeerRelay       string               `json:"peerRelay"` // "auto" or the selected relay's public key.
	PeerRelayHops   []PeerRelayHopStatus `json:"peerRelayHops,omitempty"`
	IPv4            string               `json:"ipv4"`
	IPv6            string               `json:"ipv6"`
	Online          bool                 `json:"online"`
	CanRelay        bool                 `json:"canRelay,omitempty"`
	ActivePath        string               `json:"activePath"` // "direct-*" | "unavailable-*" | "peer-relay" | "relay" | "idle"
	DirectAddr        string               `json:"directAddr,omitempty"`
	DirectBlockReason string               `json:"directBlockReason,omitempty"`
	UDPPunch          string               `json:"udpPunch,omitempty"` // "probing" | "verified" | "unconfirmed"
	MeshHops        string               `json:"meshHops,omitempty"`
	PathHops        []PeerPathHop        `json:"pathHops,omitempty"`
	RTTMillis       float64              `json:"rttMillis,omitempty"`
	LossRate        float64              `json:"lossRate,omitempty"`
	LossMeasured    bool                 `json:"-"` // Distinguishes a measured zero from no direct probe sample.
	EffectiveCostMs float64              `json:"effectiveCostMs,omitempty"`
	PathDelivery    types.PathDelivery   `json:"pathDelivery,omitzero"`
	ReverseDelivery types.PathDelivery   `json:"reversePathDelivery,omitzero"`
	PathLoad        types.PathLoad       `json:"pathLoad,omitzero"`
	ReverseLoad     types.PathLoad       `json:"reversePathLoad,omitzero"`
	RxBytes         uint64               `json:"rxBytes"`
	TxBytes         uint64               `json:"txBytes"`
	AllowedIPs      []netip.Prefix       `json:"allowedIPs,omitempty"`
	ApprovedRoutes  []netip.Prefix       `json:"approvedRoutes,omitempty"`
}

// StatusResponse represents the full local daemon status returned over LocalAPI.
type StatusResponse struct {
	State                 string                          `json:"state"` // "Running" | "Stopped"
	NetworkAuthorized     bool                            `json:"networkAuthorized"`
	TUNName               string                          `json:"tunName"`
	SystemTUN             bool                            `json:"systemTUN"`
	SelfName              string                          `json:"selfName,omitempty"`
	SelfNodeKey           string                          `json:"selfNodeKey"`
	SelfNodePublicKey     string                          `json:"selfNodePublicKey"`
	CenterNodeKey         string                          `json:"centerNodeKey,omitempty"`
	IPv4                  string                          `json:"ipv4,omitempty"`
	IPv6                  string                          `json:"ipv6,omitempty"`
	ServerURL             string                          `json:"serverUrl,omitempty"`
	ExitNode              string                          `json:"exitNode,omitempty"`
	ExitNodePublicKey     string                          `json:"exitNodePublicKey,omitempty"`
	ExitNodeState         string                          `json:"exitNodeState,omitempty"`
	ExitNodeWarning       string                          `json:"exitNodeWarning,omitempty"`
	SelfIsExitNode        bool                            `json:"selfIsExitNode,omitempty"`
	ExitConflictCleared   string                          `json:"exitConflictCleared,omitempty"`
	ExitConflictPending   string                          `json:"exitConflictPending,omitempty"`
	ExitSystemRoutes      bool                            `json:"exitSystemRoutes"`
	AllowLANAccess        bool                            `json:"allowLanAccess"`
	BlockL2Outbound       bool                            `json:"blockL2Outbound"`
	BlockDirectBypass     bool                            `json:"blockDirectBypass"`
	ExitNoFallback        bool                            `json:"exitNoFallback"`
	ExitBypass            []netip.Prefix                  `json:"exitBypass,omitempty"`
	ExitBypassDomains     []string                        `json:"exitBypassDomains,omitempty"`
	ExitBypassDNS         []string                        `json:"exitBypassDns,omitempty"`
	ExitUpstream          *exitupstream.Status            `json:"exitUpstream,omitempty"`
	NetworkError          string                          `json:"networkError,omitempty"`
	NetworkWarning        string                          `json:"networkWarning,omitempty"`
	WantRunning           bool                            `json:"wantRunning"`
	RelayMode             types.RelayMode                 `json:"relayMode"`
	CanRelay              bool                            `json:"canRelay"`
	MaxRelayMbps          float64                         `json:"maxRelayMbps,omitempty"`
	RelayConnected        bool                            `json:"relayConnected"`
	CenterRelayRTTMs      float64                         `json:"centerRelayRttMs,omitempty"`
	PeerRelayedFrames     uint64                          `json:"peerRelayedFrames"`
	PeerRelayedBytes      uint64                          `json:"peerRelayedBytes"`
	GatewayProxiedPkts    uint64                          `json:"gatewayProxiedPkts"`
	GatewayForwarding     string                          `json:"gatewayForwarding"`
	ACLActiveRules        int                             `json:"aclActiveRules"`
	ACLDroppedIn          uint64                          `json:"aclDroppedIn"`
	ACLDroppedOut         uint64                          `json:"aclDroppedOut"`
	NAT                   nat.Summary                     `json:"nat,omitzero"`
	ActiveProtocols       map[types.TransportProto]string `json:"activeProtocols,omitempty"`
	TransportListenErrors map[types.TransportProto]string `json:"transportListenErrors,omitempty"`
	MagicDNSSuffix        string                          `json:"magicDNSSuffix,omitempty"`
	Revision              uint64                          `json:"revision"`
	Peers                 []PeerStatus                    `json:"peers"`

	CenterRelaySignalingOnly bool                 `json:"centerRelaySignalingOnly,omitempty"`
	ControlMapPath           string               `json:"controlMapPath"`
	ControlViaRelay          string               `json:"controlViaRelay,omitempty"`
	NetworkMode              string               `json:"networkMode,omitempty"` // "center" | "decentralized"
	Decentralized            *DecentralizedStatus `json:"decentralized,omitempty"`
}

// MeshRouteInfo describes a single entry in the computed Smart Mesh routing table.
type MeshRouteInfo struct {
	TargetName   string   `json:"targetName"`
	TargetIPv4   string   `json:"targetIpv4"`
	Mode         string   `json:"mode"` // "direct" | "peer-relay"
	NextHopName  string   `json:"nextHopName"`
	HopChain     []string `json:"hopChain"`
	EstRTTMillis float64  `json:"estRttMillis"`
}

// MeshStatusReport summarizes local transit relay counters and Dijkstra mesh routing table.
type MeshStatusReport struct {
	CanRelay          bool            `json:"canRelay"`
	PeerRelayedFrames uint64          `json:"peerRelayedFrames"`
	PeerRelayedBytes  uint64          `json:"peerRelayedBytes"`
	Routes            []MeshRouteInfo `json:"routes"`
}

// NetCheckReport returns comprehensive NAT, STUN, UPnP/NAT-PMP, Relay, and Multi-Transport diagnostics.
type NetCheckReport struct {
	NAT              nat.Summary                     `json:"nat"`
	RelayConnected   bool                            `json:"relayConnected"`
	CenterRelayRTTMs float64                         `json:"centerRelayRttMs,omitempty"`
	LocalTransports  map[types.TransportProto]string `json:"localTransports"`
	CandidateCount   int                             `json:"candidateCount"`
	Candidates       []types.Endpoint                `json:"candidates"`
}

// PingResult reports overlay probe latency and transport route.
type PingResult struct {
	TargetName string  `json:"targetName"`
	TargetIP   string  `json:"targetIP"`
	RTTMillis  float64 `json:"rttMillis"`
	Via        string  `json:"via"` // "direct-*" | "peer-relay" | "relay"
	Endpoint   string  `json:"endpoint,omitempty"`
}

type pingWaiter struct {
	peerKey   types.PublicKey
	ch        chan pingReply
	meshProbe *meshRTTProbe
}

type pingReply struct {
	via string
	ep  string
}

// LookupDNS resolves a MagicDNS hostname to its overlay IPv4/IPv6 addresses.
func (e *Engine) LookupDNS(name string) (ipv4, ipv6 string, fqdn string, ok bool) {
	v4, v6, full, found := e.dnsResolver.LookupHost(name)
	if !found {
		return "", "", "", false
	}
	if v4.IsValid() {
		ipv4 = v4.String()
	}
	if v6.IsValid() {
		ipv6 = v6.String()
	}
	return ipv4, ipv6, full, true
}

func (e *Engine) Status() StatusResponse {
	st := e.stateMgr.Get()
	_, namesMap := e.meshRouter.AllRoutes()
	localNATKind, _, _, _ := e.natDetector.Snapshot()
	localHasPublicV6 := HasPublicIPv6Endpoint(e.collectLocalEndpoints())

	e.mu.RLock()
	running := e.running
	authorized := e.isRunning()
	nm := e.netMap
	exitPeer := e.exitNodePeer
	selfIsExitNode := hasDefaultRoute(e.selfApprovedRoutes)
	var exitConflictCleared, exitConflictPending string
	if selfIsExitNode {
		exitConflictCleared, exitConflictPending = e.exitConflictCleared, e.exitConflictPending
	}
	systemExit, networkErr, networkWarn := e.systemExitActive, e.networkError, e.networkWarning
	var exitStatus PeerStatus
	var confirmedExit, missedExit bool
	now := time.Now()
	peers := make([]PeerStatus, 0, len(nm.Peers))
	for _, p := range nm.Peers {
		pr := e.peersByKey[p.NodeKey]
		ps := PeerStatus{
			ID:             p.ID,
			Name:           p.Name,
			Hostname:       p.Hostname,
			OS:             p.OS,
			NodeKey:        p.NodeKey.ShortString(),
			NodePublicKey:  p.NodeKey.String(),
			PeerTransport:  e.peerTransportMode(p.NodeKey),
			PeerRelay:      "auto",
			Online:         p.Online,
			CanRelay:       p.CanRelay,
			AllowedIPs:     p.AllowedIPs,
			ApprovedRoutes: p.ApprovedRoutes,
			ActivePath:     "idle",
		}
		if relay := e.pinnedPeerRelay(p.NodeKey); !relay.IsZero() {
			ps.PeerRelay = relay.String()
			ps.PeerRelayHops = e.peerRelayHopStatuses(p.NodeKey, namesMap)
		}
		if p.IPv4.IsValid() {
			ps.IPv4 = p.IPv4.String()
		}
		if p.IPv6.IsValid() {
			ps.IPv6 = p.IPv6.String()
		}
		if pr != nil {
			mode, bestEp, meshRt, _ := e.peekPathDecision(pr, p.NodeKey)
			switch mode {
			case pathDecisionNone:
				if e.peerDirectOnly(p.NodeKey) {
					ps.ActivePath = "unavailable-direct"
				} else if ps.PeerRelay != "auto" {
					if _, reason, _ := e.resolveOutboundMeshPlan(p.NodeKey); reason != "" {
						ps.ActivePath = reason
					} else {
						ps.ActivePath = "unavailable-peer-relay"
					}
				} else if p := e.fixedPeerTransport(pr); p != "" {
					ps.ActivePath = "unavailable-" + string(p)
				}
			case pathDecisionPeerMesh:
				ps.ActivePath = "peer-relay"
				ps.MeshHops = formatHopNames(meshRt.Hops, namesMap)
				ps.EffectiveCostMs = meshRt.TotalCostMs
				ps.PathHops = e.meshPathHopsForPeer(p.NodeKey, nm.Self, meshRt.Hops, namesMap)
				ps.RTTMillis = e.measuredMeshRTTMillis(pr, meshRt)
			case pathDecisionDirect:
				ps.ActivePath = "direct-" + string(bestEp.Proto)
				ps.DirectAddr = bestEp.Addr
				ps.PathHops = []PeerPathHop{{From: nm.Self.Name, To: p.Name, ToKey: p.NodeKey.String(), Protocol: string(bestEp.Proto)}}
				if bq, ok := e.selector.EndpointQuality(p.NodeKey, bestEp); ok {
					ps.RTTMillis = bq.ObservedRTTMillis
					ps.LossRate, ps.LossMeasured = bq.LossRate, bq.HasLossSample
					ps.EffectiveCostMs = bq.EffectiveCostMs
					ps.PathDelivery = bq.Delivery
					ps.ReverseDelivery = bq.ReverseDelivery
					ps.PathLoad, ps.ReverseLoad = bq.Load, bq.ReverseLoad
				}
			case pathDecisionCenterRelay:
				if e.cryptoMgr.HasActiveSession(p.NodeKey) {
					ps.ActivePath = "relay"
					firstHop := PeerPathHop{From: nm.Self.Name, To: "Center relay"}
					if len(nm.Relays) > 0 {
						firstHop.Protocol = "HTTP"
						if nm.Relays[0].UseTLS {
							firstHop.Protocol = "HTTPS"
						}
					}
					ps.PathHops = []PeerPathHop{firstHop, {From: "Center relay", To: p.Name}}
				}
			}
			pr.mu.RLock()
			if mode != pathDecisionPeerMesh && ps.RTTMillis == 0 && ps.PeerRelay == "auto" && !e.peerDirectOnly(p.NodeKey) && e.fixedPeerTransport(pr) == "" && pr.lastRTTMicros > 0 {
				ps.RTTMillis = float64(pr.lastRTTMicros) / 1000.0
			}
			pr.mu.RUnlock()
			if authorized && p.Online {
				var activeUDPAddr string
				if mode == pathDecisionDirect && bestEp.Proto == types.ProtoUDP {
					activeUDPAddr = bestEp.Addr
				}
				ps.UDPPunch = e.udpPunchStatus(pr, now, activeUDPAddr)
			}
			if mode != pathDecisionDirect {
				peerHasPublicV6 := HasPublicIPv6Endpoint(p.Endpoints) || HasPublicIPv6Endpoint(e.selector.AllCandidates(p.NodeKey))
				peerNATKind := e.peerNATKindForStatus(p)
				hasMeshRelay := mode == pathDecisionPeerMesh
				if !hasMeshRelay {
					if rt, ok := e.meshRouter.Lookup(p.NodeKey); ok && rt.IsPeerRelayed {
						hasMeshRelay = true
					}
				}
				ps.DirectBlockReason = string(DiagnoseDirectBlock(localHasPublicV6, peerHasPublicV6, localNATKind, peerNATKind, hasMeshRelay))
			}
			ps.RxBytes = pr.rxBytes.Load()
			ps.TxBytes = pr.txBytes.Load()
			if pr == exitPeer {
				confirmedExit, missedExit = pr.exitProbeState()
			}
			if !ps.Online {
				dataPlaneAlive := mode == pathDecisionDirect ||
					(mode == pathDecisionPeerMesh && (ps.RTTMillis > 0 || (pr == exitPeer && confirmedExit)))
				if dataPlaneAlive {
					ps.Online = true
				}
			}
		}
		peers = append(peers, ps)
		if pr != nil && pr == exitPeer {
			exitStatus = ps
		}
	}
	e.mu.RUnlock()

	stateStr := "Stopped"
	if authorized {
		stateStr = "Running"
	} else if running {
		stateStr = "WaitingForControl"
	}
	gwPkts, _ := e.gateway.Stats()
	if e.kernelGateway != nil {
		gwPkts += e.kernelGateway.Stats()
	}
	gatewayForwarding := "userspace"
	if !e.exitUpstreamEnabled() && (e.forwardingMode == kernelforward.ModeKernel || (e.kernelGateway != nil && e.kernelGateway.Active())) {
		gatewayForwarding = "kernel"
	}
	aclRules, aclDropIn, aclDropOut := e.pktFilter.Stats()
	relayMode := st.RelayMode
	if relayMode == "" {
		relayMode = types.RelayModeAuto
	}
	centerMode := e.relayCli.mode.Load()
	publicKey := st.NodeKey.Public()
	var natReport nat.Summary
	if authorized {
		udp, tcp := e.portMapper.MappedAddrs()
		natReport = e.natDetector.FullSummary(udp, tcp)
	}
	_, systemTUN := e.tunDev.(tun.SystemDevice)
	res := StatusResponse{
		State:                 stateStr,
		NetworkAuthorized:     authorized,
		TUNName:               e.tunDev.Name(),
		SystemTUN:             systemTUN,
		SelfName:              nm.Self.Name,
		SelfNodeKey:           publicKey.ShortString(),
		SelfNodePublicKey:     publicKey.String(),
		ServerURL:             st.ServerURL,
		ExitNode:              exitTargetLabel(st.ExitNode, st.ExitNodeKey, nm.Peers),
		SelfIsExitNode:        selfIsExitNode,
		ExitConflictCleared:   exitConflictCleared,
		ExitConflictPending:   exitConflictPending,
		ExitSystemRoutes:      systemExit,
		AllowLANAccess:        st.AllowLANAccess,
		BlockL2Outbound:       st.BlockL2Outbound,
		BlockDirectBypass:     st.BlockDirectBypass,
		ExitNoFallback:        st.ExitNoFallback && st.ExitNode != "",
		ExitBypass:            st.ExitBypass,
		ExitBypassDomains:     st.ExitBypassDomains,
		ExitBypassDNS:         st.ExitBypassDNS,
		NetworkError:          networkErr,
		NetworkWarning:        networkWarn,
		WantRunning:           st.WantRunning,
		RelayMode:             relayMode,
		CanRelay:              e.effectiveCanRelay(),
		MaxRelayMbps:          st.MaxRelayMbps,
		RelayConnected:        authorized && centerMode != centerRelayDisconnected,
		CenterRelayRTTMs:      e.relayCli.RTTMillis(),
		PeerRelayedFrames:     e.peerRelayedFrames.Load(),
		PeerRelayedBytes:      e.peerRelayedBytes.Load(),
		GatewayProxiedPkts:    gwPkts,
		GatewayForwarding:     gatewayForwarding,
		ACLActiveRules:        aclRules,
		ACLDroppedIn:          aclDropIn,
		ACLDroppedOut:         aclDropOut,
		NAT:                   natReport,
		ActiveProtocols:       e.hub.LocalPorts(),
		TransportListenErrors: e.hub.ListenErrors(),
		MagicDNSSuffix:        nm.DNS.MagicDNSSuffix,
		Revision:              nm.Revision,
		Peers:                 peers,
	}
	if e.exitUpstream != nil {
		eu := e.exitUpstream.Status()
		if eu.Enabled || eu.LastError != "" || eu.Sub2ProxyURL != "" {
			res.ExitUpstream = &eu
		}
	}
	res.CenterRelaySignalingOnly = authorized && centerMode == centerRelaySignalingOnly
	path := e.currentControlMapPath()
	res.ControlMapPath, res.ControlViaRelay = path.kind(), path.relay
	if e.isDecentralizedActive() || (st.Decentralized != nil && st.Decentralized.Enabled) {
		res.NetworkMode = "decentralized"
		ds := e.DecentralizedStatus()
		res.Decentralized = &ds
	} else {
		res.NetworkMode = "center"
	}
	if authorized && !nm.CenterNodeKey.IsZero() {
		res.CenterNodeKey = nm.CenterNodeKey.String()
	}
	if st.ExitNode != "" {
		if !st.ExitNodeKey.IsZero() {
			res.ExitNodePublicKey = st.ExitNodeKey.String()
		}
		exitHasPath := strings.HasPrefix(exitStatus.ActivePath, "direct-") ||
			exitStatus.ActivePath == "peer-relay" || exitStatus.ActivePath == "relay"
		switch {
		case !running && !systemExit:
			res.ExitNodeState = "stopped"
		case networkErr != "":
			res.ExitNodeState = "error"
			res.ExitNodeWarning = networkErr
		case !authorized || exitPeer == nil || exitPathUnavailable(confirmedExit, missedExit, exitStatus.Online, exitHasPath):
			res.ExitNodeState = "unreachable"
			res.ExitNodeWarning = "Selected exit is unavailable. Captured traffic is blocked until it returns or the exit is changed."
		case !confirmedExit && !exitHasPath:
			res.ExitNodeState = "connecting"
			res.ExitNodeWarning = "No confirmed path to the selected exit."
		default:
			res.ExitNodeState = "reachable"
			if exitPeer != nil {
				exitApproved, internetOK, dnsOK := e.pktFilter.AllowsExitAccess(nm.Self, exitPeer.meta)
				switch {
				case !exitApproved:
					res.ExitNodeWarning = "Selected exit node is not approved to advertise default Internet routes."
				case !internetOK && !dnsOK:
					res.ExitNodeWarning = "Current ACL policy blocks Internet and DNS access via the selected exit node. Allow autogroup:internet and UDP port 53 to the exit node."
				case !internetOK:
					res.ExitNodeWarning = "Current ACL policy blocks Internet access via the selected exit node. Allow autogroup:internet for this device."
				case !dnsOK:
					res.ExitNodeWarning = "Current ACL policy blocks exit DNS (UDP 53) to the selected exit node; domain resolution may fail."
				}
			}
		}
	}
	if nm.Self.IPv4.IsValid() {
		res.IPv4 = nm.Self.IPv4.String()
	}
	if nm.Self.IPv6.IsValid() && !tun.IPv6Disabled(e.tunDev) {
		res.IPv6 = nm.Self.IPv6.String()
	}
	return res
}

// MeshStatus returns the computed Dijkstra multi-hop routing table and local transit statistics.
func (e *Engine) MeshStatus() MeshStatusReport {
	routes, names := e.meshRouter.AllRoutes()

	e.mu.RLock()
	ipByKey := make(map[types.PublicKey]string, len(e.netMap.Peers))
	for _, p := range e.netMap.Peers {
		if p.IPv4.IsValid() {
			ipByKey[p.NodeKey] = p.IPv4.String()
		}
	}
	e.mu.RUnlock()

	infos := make([]MeshRouteInfo, 0, len(routes))
	for _, rt := range routes {
		if relay := e.pinnedPeerRelay(rt.Destination); !relay.IsZero() {
			pinned, ok := e.meshRouter.LookupVia(rt.Destination, relay)
			if !ok {
				continue
			}
			rt = pinned
		}
		mode := "direct"
		if rt.IsPeerRelayed {
			mode = "peer-relay"
		}
		chain := make([]string, 0, len(rt.Hops))
		for _, hk := range rt.Hops {
			if n := names[hk]; n != "" {
				chain = append(chain, n)
			} else {
				chain = append(chain, hk.ShortString())
			}
		}
		nextName := names[rt.NextHop]
		if nextName == "" {
			nextName = rt.NextHop.ShortString()
		}
		targetName := names[rt.Destination]
		if targetName == "" {
			targetName = rt.Destination.ShortString()
		}
		infos = append(infos, MeshRouteInfo{
			TargetName:   targetName,
			TargetIPv4:   ipByKey[rt.Destination],
			Mode:         mode,
			NextHopName:  nextName,
			HopChain:     chain,
			EstRTTMillis: e.meshRouteRTTMillis(rt),
		})
	}
	return MeshStatusReport{
		CanRelay:          e.effectiveCanRelay(),
		PeerRelayedFrames: e.peerRelayedFrames.Load(),
		PeerRelayedBytes:  e.peerRelayedBytes.Load(),
		Routes:            infos,
	}
}

// NetCheck executes active STUN probes and compiles a local network & NAT diagnostic report.
func (e *Engine) NetCheck(ctx context.Context) NetCheckReport {
	if !e.isRunning() {
		return NetCheckReport{}
	}
	e.sendSTUNProbes(ctx, true)
	e.relayCli.SendServerPing()
	wait := time.NewTimer(250 * time.Millisecond)
	defer wait.Stop()
	e.refreshNATBehavior(ctx, true)
	select {
	case <-ctx.Done():
	case <-wait.C:
	}
	if !e.isRunning() {
		return NetCheckReport{}
	}
	if ctx.Err() == nil && !e.disableUDP && e.hub.HasProto(types.ProtoUDP) {
		e.natDetector.MarkUDPBlockedIfNoObservation()
	}
	uUDP, uTCP := e.portMapper.MappedAddrs()
	cands := e.collectLocalEndpoints()
	return NetCheckReport{
		NAT:              e.natDetector.FullSummary(uUDP, uTCP),
		RelayConnected:   e.relayCli.Connected(),
		CenterRelayRTTMs: e.relayCli.RTTMillis(),
		LocalTransports:  e.hub.LocalPorts(),
		CandidateCount:   len(cands),
		Candidates:       cands,
	}
}

// PingPeer sends an HMAC-authenticated overlay probe to target (server-assigned name, IP, or nodekey) and measures RTT.
func (e *Engine) PingPeer(ctx context.Context, target string) (*PingResult, error) {
	if !e.isRunning() {
		return nil, errors.New("engine is stopped")
	}
	target = strings.TrimSpace(strings.ToLower(target))
	pr, err := e.resolvePeer(target)
	if err != nil {
		return nil, err
	}

	pr.mu.RLock()
	peerKey := pr.meta.NodeKey
	pr.mu.RUnlock()

	probeID := cryptoRandUint64()
	replyCh := make(chan pingReply, 1)
	e.pingMu.Lock()
	e.pingWaiters[probeID] = pingWaiter{peerKey: peerKey, ch: replyCh}
	e.pingMu.Unlock()
	defer func() {
		e.pingMu.Lock()
		delete(e.pingWaiters, probeID)
		e.pingMu.Unlock()
	}()

	start := time.Now()
	pkt, err := e.buildAuthProbe(protocol.PacketPing, peerKey, probeID, start.UnixNano(), peerDiagnosticRequest)
	if err != nil {
		return nil, err
	}

	// Race direct candidates for an interactive response without scoring this burst.
	fixed := e.fixedPeerTransport(pr)
	directOnly := e.peerDirectOnly(peerKey)
	pinned := !e.pinnedPeerRelay(peerKey).IsZero() && !directOnly
	if pinned {
		if err := e.sendPeerMeshPacket(ctx, peerKey, pkt, probeID); err != nil {
			return nil, fmt.Errorf("selected peer relay unavailable for %q: %w", target, err)
		}
	} else {
		for _, ep := range e.selector.AllCandidates(peerKey) {
			if fixed != "" && ep.Proto != fixed {
				continue
			}
			if ep.Proto == types.ProtoUDP {
				e.sendPeerProbe(ctx, pr, ep, probeID, pkt, peerDiagnosticRequest, nil)
				continue
			}
			go func(targetEp types.Endpoint) {
				sCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
				defer cancel()
				e.sendPeerProbe(sCtx, pr, targetEp, probeID, pkt, peerDiagnosticRequest, nil)
			}(ep)
		}
	}

	var meshTimer, relayTimer <-chan time.Time
	if directOnly {
		e.triggerCoordinatedHolePunch(pr)
	} else if fixed == "" && !pinned {
		mesh := time.NewTimer(40 * time.Millisecond)
		relay := time.NewTimer(95 * time.Millisecond)
		defer mesh.Stop()
		defer relay.Stop()
		meshTimer, relayTimer = mesh.C, relay.C
	}

	for {
		select {
		case <-ctx.Done():
			if pinned {
				return nil, fmt.Errorf("selected peer relay unavailable for %q: %w", target, ctx.Err())
			}
			if directOnly {
				return nil, fmt.Errorf("direct path unavailable for %q: %w", target, ctx.Err())
			}
			if fixed != "" {
				return nil, fmt.Errorf("%s peer transport unavailable for %q: %w", fixed, target, ctx.Err())
			}
			return nil, ctx.Err()
		case <-meshTimer:
			if pr.allowOutboundPeerProbe(false) {
				_ = e.sendViaPeerMesh(peerKey, pkt)
			}
		case <-relayTimer:
			if e.relayCli.canRelayData() && pr.allowOutboundPeerProbe(false) {
				_ = e.relayCli.Send(peerKey, pkt)
			}
			e.triggerCoordinatedHolePunch(pr)
		case w := <-replyCh:
			rtt := time.Since(start)
			pr.mu.Lock()
			if w.via != "peer-relay" {
				pr.lastRTTMicros = rtt.Microseconds()
			}
			meta := pr.meta
			pr.mu.Unlock()
			return &PingResult{
				TargetName: meta.Name,
				TargetIP:   meta.IPv4.String(),
				RTTMillis:  float64(rtt.Microseconds()) / 1000.0,
				Via:        w.via,
				Endpoint:   w.ep,
			}, nil
		}
	}
}

func (e *Engine) resolvePeer(target string) (*peerRuntime, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	if target == "" {
		return nil, errors.New("peer is required")
	}
	if key, err := types.ParsePublicKey(target); err == nil {
		if pr := e.peersByKey[key]; pr != nil {
			return pr, nil
		}
	}
	if ip, err := netip.ParseAddr(target); err == nil {
		if pr, ok := e.peersByIP[ip]; ok {
			return pr, nil
		}
	}
	suffix := "." + strings.ToLower(e.netMap.DNS.MagicDNSSuffix)
	cleanName := strings.TrimSuffix(target, suffix)
	var prefixMatch *peerRuntime
	var ambiguous bool
	for _, pr := range e.peersByKey {
		pr.mu.RLock()
		match := strings.EqualFold(pr.meta.Name, cleanName)
		pr.mu.RUnlock()
		if match {
			return pr, nil
		}
		if strings.HasPrefix(pr.nodeKey.String(), target) {
			ambiguous = prefixMatch != nil
			prefixMatch = pr
		}
	}
	if ambiguous {
		return nil, fmt.Errorf("peer key prefix %q is ambiguous", target)
	}
	if prefixMatch != nil {
		return prefixMatch, nil
	}
	return nil, fmt.Errorf("peer %q not found in NetMap", target)
}

func formatHopNames(hops []types.PublicKey, names map[types.PublicKey]string) string {
	parts := make([]string, 0, len(hops))
	for _, k := range hops {
		if n := names[k]; n != "" {
			parts = append(parts, n)
		} else {
			parts = append(parts, k.ShortString())
		}
	}
	return strings.Join(parts, " -> ")
}
