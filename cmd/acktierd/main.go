package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/engine"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

type dispatchKind int

const (
	dispatchDaemon dispatchKind = iota
	dispatchHelp
	dispatchSubcommand
	dispatchUnknown
)

func classifyCommand(args []string) (dispatchKind, string, []string) {
	if len(args) == 0 {
		return dispatchDaemon, "", nil
	}
	first := args[0]
	switch first {
	case "-h", "--help", "-help", "help":
		return dispatchHelp, "", args[1:]
	case "daemon", "run":
		return dispatchDaemon, "", args[1:]
	case "join", "up", "down", "restart", "status", "mesh", "netcheck", "dns", "exit-node", "exit-upstream", "transport", "peer-relay", "ping", "service", "key", "route", "acl", "node-key", "trusted-node", "p2p":
		return dispatchSubcommand, first, args[1:]
	}
	if strings.HasPrefix(first, "-") {
		return dispatchDaemon, "", args
	}
	return dispatchUnknown, first, args[1:]
}

func main() {
	apiBase := strings.TrimSpace(os.Getenv("ACKTIER_API"))

	kind, cmd, args := classifyCommand(os.Args[1:])
	switch kind {
	case dispatchHelp:
		printUsage(os.Stdout)
		return
	case dispatchDaemon:
		runDaemon(args)
		return
	case dispatchUnknown:
		fmt.Fprintf(os.Stderr, "error: unknown command %q\n\n", cmd)
		printUsage(os.Stderr)
		os.Exit(1)
	}

	switch cmd {
	case "join":
		runJoin(args)
	case "up":
		runUp(apiBase, args)
	case "down":
		runDown(apiBase, args)
	case "restart":
		runRestart(apiBase, args)
	case "status":
		runStatus(apiBase, args)
	case "mesh":
		runMesh(apiBase, args)
	case "netcheck":
		runNetCheck(apiBase, args)
	case "dns":
		runDNS(apiBase, args)
	case "exit-node":
		runExitNode(apiBase, args)
	case "exit-upstream":
		runExitUpstream(apiBase, args)
	case "transport":
		runPeerTransport(apiBase, args)
	case "peer-relay":
		runPeerRelay(apiBase, args)
	case "ping":
		runPing(apiBase, args)
	case "service":
		runServiceCmd(args)
	case "key":
		runAdminKey(args)
	case "route":
		runAdminRoute(args)
	case "acl":
		runAdminACL(args)
	case "node-key":
		runNodeKey(args)
	case "trusted-node":
		runTrustedNode(args)
	case "p2p":
		runP2P(apiBase, args)
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `AckTier Node & CLI (acktierd) - Next-Gen Overlay Mesh Networking

Usage:
  Daemon mode (default when no subcommand is given):
    acktierd [daemon] [daemon flags]

  Control & diagnostics commands:
    acktierd join --state <path> [--status] (otherwise reads a JSON registration request on stdin)
    acktierd up --server <https-url> [--auth-key <key>] [--hostname <name>] [--relay-mode auto|on|off] [--advertise-routes <cidr,...>] [--advertise-exit-node] [--exit-node <peer>] [--allow-lan-access]
    acktierd down [--api <url>]
    acktierd restart [--api <local-endpoint>] [--state <enrolled-profile>]
    acktierd status [--json]
    acktierd mesh [--json]
    acktierd netcheck [--json]
    acktierd dns <hostname>
    acktierd exit-node [--allow-lan-access[=true|false]] [--block-l2-outbound[=true|false]] [--exit-bypass <ip-or-cidr,...>] [--exit-bypass-domains <rule,...>] [--exit-bypass-dns <ip,...>] <peer-name-or-none>
    acktierd exit-upstream [status|set|rotate|clear] [flags]
    acktierd exit-upstream publish [config.json] | list <exit> | select <exit> <id|default>
  acktierd transport [<peer> <udp|tcp|hy2|anytls>]
  acktierd peer-relay <peer> <auto | relay[@proto] [hop[@proto] ...]>
    acktierd ping <peer-name-or-ip> [-c <count>]
    acktierd p2p init|invite|join|approve|revoke|status|recovery-export|recovery-import [flags]
    acktierd service install|uninstall|start|stop|restart|status [flags]

  Trusted node & center administration commands:
    acktierd node-key [--state <path>]
    acktierd trusted-node pair|join-local|requests|nodes|prepare-member|apply|renew|watch|key-create|key-list|key-revoke [flags]
    acktierd key create --server <https-url> --admin-token <token> [--tenant <id>] [--tls-ca <ca.pem>] [--reusable] [--label <name>]
    acktierd route approve --server <https-url> --admin-token <token> [--tenant <id>] [--tls-ca <ca.pem>] --node <id> --routes <cidr,...>
    acktierd acl set --server <https-url> --admin-token <token> [--tenant <id>] [--tls-ca <ca.pem>] --file <policy.json>

Daemon flags:`)
	fs, _ := newDaemonFlagSet()
	fs.SetOutput(w)
	fs.PrintDefaults()
}

func runUp(apiBase string, args []string) {
	fs := flag.NewFlagSet("up", flag.ExitOnError)
	apiFlag := fs.String("api", apiBase, "LocalAPI base URL")
	serverURL := fs.String("server", "", "AckTier Control Server URL (https:// required for non-loopback)")
	authKey := fs.String("auth-key", "", "PreAuthKey for new node registration")
	hostname := fs.String("hostname", "", "Desired node hostname")
	routesCSV := fs.String("advertise-routes", "", "Comma-separated subnet CIDRs to advertise")
	advExit := fs.Bool("advertise-exit-node", false, "Offer this node as a global Exit Node (0.0.0.0/0, ::/0)")
	exitNode := fs.String("exit-node", "", "Select peer name or IP as global Exit Node (or 'none')")
	allowLAN := fs.Bool("allow-lan-access", true, "Keep directly connected physical LAN routes outside the exit tunnel (omit to keep the saved setting)")
	blockL2 := fs.Bool("block-l2-outbound", false, "Block L2-specific outbound traffic (broadcast/multicast/link-local and non-gateway L2 frames) on physical interfaces (omit to keep the saved setting)")
	relayMode := fs.String("relay-mode", "auto", "Peer relay mode: auto (public IP auto-enables) | on | off")
	maxRelayMbps := fs.Float64("relay-max-mbps", 0, "Optional transit relay bandwidth limit in Mbps")
	canRelay := fs.Bool("can-relay", false, "Force enable peer relay (alias for --relay-mode=on)")
	insecureHTTP := fs.Bool("insecure-http", false, "Allow plaintext HTTP/Relay to non-loopback server (lab testing only)")
	_ = fs.Parse(args)

	var routes []netip.Prefix
	if *routesCSV != "" {
		for _, part := range strings.Split(*routesCSV, ",") {
			pfx, err := netip.ParsePrefix(strings.TrimSpace(part))
			if err != nil {
				fatalf("invalid route CIDR %q: %v", part, err)
			}
			routes = append(routes, pfx)
		}
	}
	if *advExit {
		routes = append(routes, netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"))
	}

	sigCtx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()

	dc := client.NewDaemonClient(*apiFlag, nil)
	opts := client.UpOptions{
		ServerURL:         *serverURL,
		AuthKey:           *authKey,
		Hostname:          *hostname,
		AdvertisedRoutes:  routes,
		ExitNode:          *exitNode,
		AllowLANAccess:    optionalBoolFlag(fs, "allow-lan-access", allowLAN),
		BlockL2Outbound:   optionalBoolFlag(fs, "block-l2-outbound", blockL2),
		RelayMode:         types.RelayMode(*relayMode),
		MaxRelayMbps:      *maxRelayMbps,
		CanRelay:          *canRelay,
		AllowInsecureHTTP: *insecureHTTP,
		TrustOnFirstUse:   true,
	}
	nm, err := dc.Up(sigCtx, opts)
	if err != nil && isWaitingForOwnerApproval(err) {
		if st, stErr := dc.Status(sigCtx); stErr == nil && st.SelfNodePublicKey != "" {
			fmt.Printf("Join request submitted. Waiting for administrator approval...\n  Node Key  : %s\n", st.SelfNodePublicKey)
		} else {
			fmt.Println("Join request submitted. Waiting for administrator approval...")
		}
		opts.AuthKey = ""
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-sigCtx.Done():
				fatalf("canceled while waiting for administrator approval")
			case <-ticker.C:
			}
			nm, err = dc.Up(sigCtx, opts)
			if err == nil {
				break
			}
			if !isWaitingForOwnerApproval(err) {
				fatalf("%v", err)
			}
		}
	} else if err != nil {
		fatalf("%v", err)
	}
	fmt.Printf("AckTier is UP!\n  Node Name : %s\n  IPv4      : %s\n  IPv6      : %s\n  Peers     : %d\n",
		nm.Self.Name, nm.Self.IPv4, nm.Self.IPv6, len(nm.Peers))
}

func isWaitingForOwnerApproval(err error) bool {
	return err != nil && strings.Contains(err.Error(), engine.ErrAwaitingOwner.Error())
}

func runDown(apiBase string, args []string) {
	fs := flag.NewFlagSet("down", flag.ExitOnError)
	apiFlag := fs.String("api", apiBase, "LocalAPI base URL")
	_ = fs.Parse(args)

	dc := client.NewDaemonClient(*apiFlag, nil)
	if err := dc.Down(context.Background()); err != nil {
		fatalf("%v", err)
	}
	fmt.Println("AckTier network disconnected (all sessions and flows cleared).")
}

func runStatus(apiBase string, args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	apiFlag := fs.String("api", apiBase, "LocalAPI base URL")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	_ = fs.Parse(args)

	dc := client.NewDaemonClient(*apiFlag, nil)
	st, err := dc.Status(context.Background())
	if err != nil {
		fatalf("%v", err)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(st)
		return
	}

	writeStatusOutput(os.Stdout, st)
}

func writeStatusOutput(w io.Writer, st *client.StatusResponse) {
	fmt.Fprintf(w, "State: %s | TUN: %s | NAT: %s | AutoRelay: %v (%s) | Relay Connected: %v\n",
		st.State, st.TUNName, st.NAT.Type, st.CanRelay, st.RelayMode, st.RelayConnected)
	if st.NetworkMode == "decentralized" {
		if st.Decentralized != nil {
			role := "member"
			if st.Decentralized.IsAdmin {
				role = "admin"
			}
			line := fmt.Sprintf("Mode: decentralized (%s, policy v%d)", role, st.Decentralized.PolicyVersion)
			if st.Decentralized.IsAdmin && len(st.Decentralized.PendingJoins) > 0 {
				line += fmt.Sprintf(" | Pending joins: %d", len(st.Decentralized.PendingJoins))
			} else if !st.Decentralized.IsAdmin && st.Decentralized.PendingApproval {
				line += " | Awaiting admin approval"
			}
			fmt.Fprintln(w, line)
		} else {
			fmt.Fprintln(w, "Mode: decentralized")
		}
	}
	if st.CenterRelaySignalingOnly {
		fmt.Fprintln(w, "Center relay: signaling only")
	}
	switch st.ControlMapPath {
	case "relay":
		fmt.Fprintf(w, "NetMap: via relay peer %s\n", st.ControlViaRelay)
	case "direct", "disconnected":
		fmt.Fprintf(w, "NetMap: %s\n", st.ControlMapPath)
	}
	if st.SelfIsExitNode {
		fmt.Fprintln(w, "Self exit node: active (cannot use another global exit node)")
	}
	if st.ExitConflictCleared != "" {
		fmt.Fprintf(w, "Exit conflict: cleared previous global exit node %s because this device is approved as an exit node\n", st.ExitConflictCleared)
	}
	if st.ExitConflictPending != "" {
		fmt.Fprintf(w, "Exit conflict: selection %s cleared; system route removal is not yet confirmed\n", st.ExitConflictPending)
	}
	if st.ExitNode != "" {
		fmt.Fprintf(w, "Exit node: %s | %s | System routes: %t | LAN access: %t | Block L2 outbound: %t | Block direct bypass: %t | No fallback: %t\n",
			st.ExitNode, st.ExitNodeState, st.ExitSystemRoutes, st.AllowLANAccess, st.BlockL2Outbound, st.BlockDirectBypass, st.ExitNoFallback)
		if len(st.ExitBypass) > 0 || len(st.ExitBypassDomains) > 0 || len(st.ExitBypassDNS) > 0 {
			fmt.Fprintf(w, "Exit bypass: CIDRs=%d | Domains=%d | Direct DNS=%v\n",
				len(st.ExitBypass), len(st.ExitBypassDomains), st.ExitBypassDNS)
		}
		if st.ExitNodeWarning != "" {
			fmt.Fprintf(w, "Exit warning: %s\n", st.ExitNodeWarning)
		}
	}
	if line := formatExitUpstreamSummary(st.ExitUpstream); line != "" {
		fmt.Fprintln(w, line)
	}
	if st.NetworkError != "" {
		fmt.Fprintf(w, "System network error: %s\n", st.NetworkError)
	}
	if st.NetworkWarning != "" {
		fmt.Fprintf(w, "System network warning: %s\n", st.NetworkWarning)
	}
	if st.IPv4 != "" {
		fmt.Fprintf(w, "Self : %-15s %-20s (%s)\n\n", st.IPv4, st.SelfName, st.SelfNodeKey)
	}
	if len(st.Peers) == 0 {
		fmt.Fprintln(w, "No peers in network yet.")
		return
	}

	hasDualSymNAT := false
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "IPV4\tNAME\tOS\tSTATUS\tPATH\tRTT\tRX/TX")
	for _, p := range st.Peers {
		onlineStr := "offline"
		if p.Online {
			onlineStr = "online"
		}
		pathStr := p.ActivePath
		if p.DirectAddr != "" {
			pathStr = fmt.Sprintf("%s (%s)", p.ActivePath, p.DirectAddr)
		} else if p.MeshHops != "" {
			pathStr = fmt.Sprintf("%s (%s)", p.ActivePath, p.MeshHops)
		}
		if p.DirectBlockReason != "" {
			pathStr = fmt.Sprintf("%s [%s]", pathStr, p.DirectBlockReason)
			if p.DirectBlockReason == string(engine.DirectBlockDualIPv4SymmetricNAT) {
				hasDualSymNAT = true
			}
		}
		rttStr := "-"
		if p.RTTMillis > 0 {
			rttStr = fmt.Sprintf("%.2fms", p.RTTMillis)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%dB / %dB\n",
			p.IPv4, p.Name, p.OS, onlineStr, pathStr, rttStr, p.RxBytes, p.TxBytes)
	}
	_ = tw.Flush()
	if hasDualSymNAT {
		fmt.Fprintln(w, "\nNote: Direct peer-to-peer connection is blocked by pure IPv4 dual Symmetric NAT ([dual_ipv4_symmetric_nat]). Enable public IPv6 on either side or add a 3rd relay-capable peer.")
	}
}

func runMesh(apiBase string, args []string) {
	fs := flag.NewFlagSet("mesh", flag.ExitOnError)
	apiFlag := fs.String("api", apiBase, "LocalAPI base URL")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	_ = fs.Parse(args)

	dc := client.NewDaemonClient(*apiFlag, nil)
	rep, err := dc.Mesh(context.Background())
	if err != nil {
		fatalf("%v", err)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return
	}

	fmt.Printf("Peer Relay Enabled: %v | Forwarded: %d frames (%d bytes)\n\n",
		rep.CanRelay, rep.PeerRelayedFrames, rep.PeerRelayedBytes)
	if len(rep.Routes) == 0 {
		fmt.Println("No mesh routes computed yet.")
		return
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TARGET\tIPV4\tMODE\tNEXT HOP\tEST RTT\tHOP CHAIN")
	for _, r := range rep.Routes {
		rtt := "—"
		if r.EstRTTMillis > 0 {
			rtt = fmt.Sprintf("%.2fms", r.EstRTTMillis)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			r.TargetName, r.TargetIPv4, r.Mode, r.NextHopName, rtt, strings.Join(r.HopChain, " -> "))
	}
	_ = tw.Flush()
}

func runNetCheck(apiBase string, args []string) {
	fs := flag.NewFlagSet("netcheck", flag.ExitOnError)
	apiFlag := fs.String("api", apiBase, "LocalAPI base URL")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	_ = fs.Parse(args)

	dc := client.NewDaemonClient(*apiFlag, nil)
	rep, err := dc.NetCheck(context.Background())
	if err != nil {
		fatalf("%v", err)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return
	}

	fmt.Println("AckTier NetCheck Report")
	fmt.Println("------------------------------------------------")
	fmt.Printf("  Local IPv4 NAT    : %s\n", rep.NAT.Type)
	if rep.NAT.Mapping != "" {
		fmt.Printf("  UDP Mapping       : %s\n", rep.NAT.Mapping)
	}
	if rep.NAT.Filtering != "" {
		fmt.Printf("  Inbound Filtering : %s\n", rep.NAT.Filtering)
	}
	if rep.NAT.PublicUDPAddr != "" {
		fmt.Printf("  STUN Public UDP   : %s (RTT %.2f ms)\n", rep.NAT.PublicUDPAddr, rep.NAT.STUNLatencyMs)
	}
	if rep.NAT.AltPublicUDPAddr != "" {
		fmt.Printf("  STUN Alt UDP      : %s (Port Step %+d)\n", rep.NAT.AltPublicUDPAddr, rep.NAT.PortStep)
	}
	if rep.NAT.UPnPMappedUDP != "" || rep.NAT.UPnPMappedTCP != "" {
		fmt.Printf("  UPnP / NAT-PMP    : UDP=%s TCP=%s\n", rep.NAT.UPnPMappedUDP, rep.NAT.UPnPMappedTCP)
	}
	fmt.Printf("  Relay Connected   : %v\n", rep.RelayConnected)
	fmt.Printf("  Bound Transports  : %v\n", rep.LocalTransports)
	fmt.Printf("  Advertised Cand.  : %d endpoints\n", rep.CandidateCount)
}

func runPing(apiBase string, args []string) {
	fs := flag.NewFlagSet("ping", flag.ExitOnError)
	apiFlag := fs.String("api", apiBase, "LocalAPI base URL")
	count := fs.Int("c", 4, "Number of probes to send")
	_ = fs.Parse(args)
	if fs.NArg() < 1 {
		fatalf("usage: acktierd ping <peer-name-or-ip>")
	}
	target := fs.Arg(0)
	dc := client.NewDaemonClient(*apiFlag, nil)

	for i := 0; i < *count; i++ {
		res, err := dc.Ping(context.Background(), target, 3*time.Second)
		if err != nil {
			fmt.Printf("ping %s: %v\n", target, err)
		} else {
			fmt.Printf("pong from %s (%s) via %s [%s] time=%.2f ms\n",
				res.TargetName, res.TargetIP, res.Via, res.Endpoint, res.RTTMillis)
		}
		if i+1 < *count {
			time.Sleep(500 * time.Millisecond)
		}
	}
}

func runDNS(apiBase string, args []string) {
	if len(args) == 0 {
		fatalf("usage: acktierd dns <hostname>")
	}
	dc := client.NewDaemonClient(apiBase, nil)
	res, err := dc.LookupDNS(context.Background(), args[0])
	if err != nil {
		fatalf("%v", err)
	}
	fmt.Printf("FQDN : %s\nIPv4 : %s\nIPv6 : %s\n", res.FQDN, res.IPv4, res.IPv6)
}

func splitCSVList(raw string) []string {
	out := []string{}
	for _, item := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(item); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func runExitNode(apiBase string, args []string) {
	fs := flag.NewFlagSet("exit-node", flag.ExitOnError)
	allowLAN := fs.Bool("allow-lan-access", true, "Keep directly connected physical LAN routes outside the exit tunnel (omit to keep the saved setting)")
	blockL2 := fs.Bool("block-l2-outbound", false, "Block L2-specific outbound traffic (broadcast/multicast/link-local and non-gateway L2 frames) on physical interfaces (omit to keep the saved setting)")
	blockBypass := fs.Bool("block-direct-bypass", false, "Block non-LAN outbound traffic from bypassing the exit tunnel via physical interfaces (omit to keep the saved setting)")
	noFallback := fs.Bool("exit-no-fallback", false, "Fail closed instead of ever falling back to direct Internet if exit/relay/daemon fails (requires an exit node)")
	bypassFlag := fs.String("exit-bypass", "", "Comma-separated IPs or CIDRs to route directly (an empty value clears the list)")
	bypassDomainsFlag := fs.String("exit-bypass-domains", "", "Comma-separated domain rules (e.g. bilibili.com,*.cn,full:ip.cn,keyword:baidu) to resolve and route directly (empty clears)")
	bypassDNSFlag := fs.String("exit-bypass-dns", "", "Comma-separated direct DNS servers (IP or IP:port) for bypassed domains (empty clears)")
	// Accept flags before or after the peer name.
	var target string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		target, args = args[0], args[1:]
	}
	_ = fs.Parse(args)
	var (
		bypass        []string
		bypassDomains []string
		bypassDNS     []string
		visitedCount  int
	)
	fs.Visit(func(f *flag.Flag) {
		visitedCount++
		switch f.Name {
		case "exit-bypass":
			bypass = splitCSVList(*bypassFlag)
		case "exit-bypass-domains":
			bypassDomains = splitCSVList(*bypassDomainsFlag)
		case "exit-bypass-dns":
			bypassDNS = splitCSVList(*bypassDNSFlag)
		}
	})
	keepTarget := false
	if target == "" && fs.NArg() == 1 {
		target = fs.Arg(0)
	} else if target == "" && fs.NArg() == 0 && visitedCount > 0 {
		keepTarget = true
	} else if target == "" || fs.NArg() != 0 {
		fatalf("usage: acktierd exit-node [--allow-lan-access[=true|false]] [--block-l2-outbound[=true|false]] [--block-direct-bypass[=true|false]] [--exit-no-fallback[=true|false]] [--exit-bypass <ip-or-cidr,...>] [--exit-bypass-domains <rule,...>] [--exit-bypass-dns <ip,...>] <peer-name-or-none>")
	}
	dc := client.NewDaemonClient(apiBase, nil)
	if err := dc.ApplyExitNodeOptions(context.Background(), client.ExitNodeRequest{
		ExitNode:          target,
		KeepExitNode:      keepTarget,
		AllowLAN:          optionalBoolFlag(fs, "allow-lan-access", allowLAN),
		BlockL2Outbound:   optionalBoolFlag(fs, "block-l2-outbound", blockL2),
		BlockDirectBypass: optionalBoolFlag(fs, "block-direct-bypass", blockBypass),
		ExitNoFallback:    optionalBoolFlag(fs, "exit-no-fallback", noFallback),
		ExitBypass:        bypass,
		ExitBypassDomains: bypassDomains,
		ExitBypassDNS:     bypassDNS,
	}); err != nil {
		fatalf("%v", err)
	}
	if keepTarget {
		fmt.Println("Exit node options updated.")
	} else {
		fmt.Printf("Exit node updated to: %s\n", target)
	}
}

func optionalBoolFlag(fs *flag.FlagSet, name string, value *bool) *bool {
	var selected *bool
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			selected = value
		}
	})
	return selected
}

type adminCommonFlags struct {
	serverURL    *string
	token        *string
	tlsCA        *string
	tenant       *string
	insecureHTTP *bool
}

func bindAdminCommonFlags(fs *flag.FlagSet) adminCommonFlags {
	return adminCommonFlags{
		serverURL:    fs.String("server", "http://127.0.0.1:8080", "Control Server URL"),
		token:        fs.String("admin-token", os.Getenv("ACKTIER_ADMIN_TOKEN"), "Admin Bearer Token"),
		tlsCA:        fs.String("tls-ca", os.Getenv("ACKTIER_TLS_CA"), "Optional Root CA PEM file"),
		tenant:       fs.String("tenant", os.Getenv("ACKTIER_TENANT"), "Optional target tenant ID or slug for multi-tenant centers"),
		insecureHTTP: fs.Bool("insecure-http", false, "Allow plaintext HTTP on non-loopback server (lab testing only)"),
	}
}

func buildAdminClient(serverURL, token, tlsCA, tenant string, insecureHTTP bool) *client.AdminClient {
	ac := client.NewAdminClient(serverURL, token, nil)
	if err := ac.ConfigureTLS(tlsCA, insecureHTTP); err != nil {
		fatalf("%v", err)
	}
	ac.SetTenant(tenant)
	return ac
}

func runAdminKey(args []string) {
	if len(args) == 0 || args[0] != "create" {
		fatalf("usage: acktierd key create --server <url> --admin-token <token> [--tenant <id>] [--tls-ca <ca.pem>] [--reusable] [--label <name>]")
	}
	fs := flag.NewFlagSet("key create", flag.ExitOnError)
	common := bindAdminCommonFlags(fs)
	reusable := fs.Bool("reusable", true, "Allow multiple nodes to use this key")
	label := fs.String("label", "cli-key", "Key label")
	_ = fs.Parse(args[1:])

	ac := buildAdminClient(*common.serverURL, *common.token, *common.tlsCA, *common.tenant, *common.insecureHTTP)
	pak, err := ac.CreatePreAuthKey(context.Background(), client.CreateKeyOptions{
		Label:    *label,
		Reusable: *reusable,
	})
	if err != nil {
		fatalf("%v", err)
	}
	fmt.Printf("Created PreAuthKey:\n  ID       : %s\n  Key      : %s\n  Reusable : %v\n  Expires  : %s\n",
		pak.ID, pak.Key, pak.Reusable, pak.ExpiresAt.Format(time.RFC3339))
}

func runAdminRoute(args []string) {
	if len(args) == 0 || args[0] != "approve" {
		fatalf("usage: acktierd route approve --server <url> --admin-token <token> [--tenant <id>] [--tls-ca <ca.pem>] --node <id> --routes <cidr,...>")
	}
	fs := flag.NewFlagSet("route approve", flag.ExitOnError)
	common := bindAdminCommonFlags(fs)
	nodeID := fs.Uint64("node", 0, "Target Node ID")
	routesCSV := fs.String("routes", "", "Comma-separated CIDRs to approve")
	_ = fs.Parse(args[1:])
	if *nodeID == 0 {
		fatalf("--node <id> is required")
	}
	var pfxs []netip.Prefix
	if *routesCSV != "" {
		for _, p := range strings.Split(*routesCSV, ",") {
			pfx, err := netip.ParsePrefix(strings.TrimSpace(p))
			if err != nil {
				fatalf("invalid CIDR %q: %v", p, err)
			}
			pfxs = append(pfxs, pfx)
		}
	}
	ac := buildAdminClient(*common.serverURL, *common.token, *common.tlsCA, *common.tenant, *common.insecureHTTP)
	if _, err := ac.ApproveRoutes(context.Background(), types.NodeID(*nodeID), pfxs); err != nil {
		fatalf("%v", err)
	}
	fmt.Printf("Approved routes %v on node #%d.\n", pfxs, *nodeID)
}

func runAdminACL(args []string) {
	if len(args) == 0 || args[0] != "set" {
		fatalf("usage: acktierd acl set --server <url> --admin-token <token> [--tenant <id>] [--tls-ca <ca.pem>] --file <policy.json>")
	}
	fs := flag.NewFlagSet("acl set", flag.ExitOnError)
	common := bindAdminCommonFlags(fs)
	filePath := fs.String("file", "", "Path to ACL policy JSON file")
	_ = fs.Parse(args[1:])
	raw, err := os.ReadFile(*filePath)
	if err != nil {
		fatalf("read policy file: %v", err)
	}
	var pol types.ACLPolicy
	if err := json.Unmarshal(raw, &pol); err != nil {
		fatalf("parse policy json: %v", err)
	}
	ac := buildAdminClient(*common.serverURL, *common.token, *common.tlsCA, *common.tenant, *common.insecureHTTP)
	if _, err := ac.SetACL(context.Background(), pol); err != nil {
		fatalf("%v", err)
	}
	fmt.Println("Zero-Trust ACL Policy applied and pushed to all connected nodes!")
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}
