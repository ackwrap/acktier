package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/cnrules"
	"github.com/ackwrap/acktier/internal/daemon/dns"
	"github.com/ackwrap/acktier/internal/daemon/engine"
	"github.com/ackwrap/acktier/internal/daemon/enrollment"
	"github.com/ackwrap/acktier/internal/daemon/localapi"
	"github.com/ackwrap/acktier/internal/daemon/service"
	"github.com/ackwrap/acktier/internal/daemon/trustednode"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

var errDaemonRestart = errors.New("daemon restart requested")

type daemonFlags struct {
	configPath        string
	statePath         string
	requireJoined     bool
	ipcAddr           string
	apiAddr           string
	allowRemoteAPI    bool
	udpAddr           string
	tcpAddr           string
	hy2Addr           string
	anyTLSAddr        string
	enableUPnP        bool
	enableLANDis      bool
	enablePublicSTUN  bool
	publicSTUNServers string
	tunMode           string
	ifName            string
	mtu               int
	exitForwarding    string
	exitUpstream      string
	sub2ProxyURL      string
	exitUpstreamMode  string
	exitUpstreamDNS   string
	relayMode         string
	maxRelayMbps      float64
	canRelay          bool
	serverURL         string
	authKey           string
	hostname          string
	advertiseRoutes   string
	advertiseExitNode bool
	exitNode          string
	allowLANAccess    bool
	exitBypass        string
	exitBypassDomains string
	exitBypassCN      bool
	exitBypassDNS     string
	tlsCAFile         string
	allowInsecureHTTP bool
	controlLeaseTTL   time.Duration
	trustedDir        string
	savedListeners    bool
	liveListeners     bool

	parsedAdvertisedRoutes []netip.Prefix
	parsedExitBypass       []string
	parsedExitBypassDom    []string
	parsedExitBypassDNS    []string
	allowLANAccessSet      bool
	exitBypassSet          bool
	exitBypassDomainsSet   bool
	exitBypassCNSet        bool
	exitBypassDNSSet       bool
}

func newDaemonFlagSet() (*flag.FlagSet, *daemonFlags) {
	return newDaemonFlagSetWithHandling(flag.ExitOnError)
}

func newDaemonFlagSetWithHandling(errorHandling flag.ErrorHandling) (*flag.FlagSet, *daemonFlags) {
	fs := flag.NewFlagSet("acktierd", errorHandling)
	opts := &daemonFlags{}
	fs.StringVar(&opts.configPath, "config", "", "Optional JSON/JSONC configuration file path (falls back to ACKTIER_CONFIG)")
	// Keep the existing default path so upgrades reuse the node identity.
	fs.StringVar(&opts.statePath, "state", "./data/acktierd-state.json", "Path to node persistent state")
	fs.BoolVar(&opts.requireJoined, "require-joined", false, "Require previously verified center enrollment before starting")
	fs.StringVar(&opts.ipcAddr, "ipc", "auto", "Kernel IPC endpoint: auto | off | pipe://... | unix://...")
	fs.StringVar(&opts.apiAddr, "api", localapi.DefaultAddr, "Optional loopback TCP LocalAPI listen address (empty to disable TCP port)")
	fs.BoolVar(&opts.allowRemoteAPI, "insecure-remote-api", false, "Allow binding LocalAPI on non-loopback address (UNSAFE)")
	fs.StringVar(&opts.udpAddr, "udp", "0.0.0.0:0", "UDP direct data-plane bind address (empty to disable)")
	fs.StringVar(&opts.tcpAddr, "tcp", "0.0.0.0:0", "TCP direct data-plane bind address (empty to disable)")
	fs.StringVar(&opts.hy2Addr, "hy2", "0.0.0.0:0", "Hysteria 2 direct UDP listener (empty to disable)")
	fs.StringVar(&opts.anyTLSAddr, "anytls", "0.0.0.0:0", "AnyTLS direct TCP listener (empty to disable)")
	fs.BoolVar(&opts.enableUPnP, "upnp", true, "Enable UPnP IGD & NAT-PMP automatic port mapping")
	fs.BoolVar(&opts.enableLANDis, "lan-discovery", true, "Enable L2 LAN peer discovery beacons")
	fs.BoolVar(&opts.enablePublicSTUN, "public-stun", true, "Fall back to polite public RFC 5389 STUN servers when center STUN is unavailable")
	fs.StringVar(&opts.publicSTUNServers, "stun-servers", "", "Optional comma-separated standard RFC 5389 STUN servers (empty uses built-in multi-provider pool)")
	fs.StringVar(&opts.tunMode, "tun", "auto", "TUN device mode: auto | os | memory")
	fs.StringVar(&opts.ifName, "ifname", tun.DefaultInterfaceName, "System TUN name on Linux and Windows (macOS assigns utunN)")
	fs.IntVar(&opts.mtu, "mtu", tun.DefaultMTU, "Inner tunnel MTU in bytes")
	fs.StringVar(&opts.exitForwarding, "exit-forwarding", "auto", "Gateway forwarding: auto | userspace | kernel (auto prefers Linux kernel forwarding when safe)")
	fs.StringVar(&opts.exitUpstream, "exit-upstream", "", "Comma-separated upstream SOCKS5 proxy URLs (socks5://[user:pass@]host:port) for exit-node traffic")
	fs.StringVar(&opts.sub2ProxyURL, "sub2proxy", "", "Optional sub2proxy HTTP Feed URL (e.g. http://127.0.0.1:38470 or auto) for exit-node upstream pool")
	fs.StringVar(&opts.exitUpstreamMode, "exit-upstream-mode", "random", "Exit upstream proxy selection mode: random | per-flow")
	fs.StringVar(&opts.exitUpstreamDNS, "exit-upstream-dns", defaultExitUpstreamDNS, "Comma-separated DNS servers queried over SOCKS5 upstream")
	fs.StringVar(&opts.relayMode, "relay-mode", "auto", "Peer relay mode: auto (public IP auto-enables) | on | off")
	fs.Float64Var(&opts.maxRelayMbps, "relay-max-mbps", 0, "Optional transit relay bandwidth limit in Mbps (0 = unlimited)")
	fs.BoolVar(&opts.canRelay, "can-relay", false, "Force enable peer relay (alias for -relay-mode=on)")
	fs.StringVar(&opts.serverURL, "server", "", "Optional Control Server URL for immediate auto-up")
	fs.StringVar(&opts.authKey, "auth-key", "", "Optional enrollment code for with-code registration (leave empty for code-less join)")
	fs.StringVar(&opts.hostname, "hostname", "", "Optional desired node hostname")
	fs.StringVar(&opts.advertiseRoutes, "advertise-routes", "", "Optional comma-separated subnet CIDRs to advertise on auto-up")
	fs.BoolVar(&opts.advertiseExitNode, "advertise-exit-node", false, "Offer this node as an Exit Node (0.0.0.0/0, ::/0) on auto-up")
	fs.StringVar(&opts.exitNode, "exit-node", "", "Optional peer name/IP to select as global Exit Node on auto-up (or 'none')")
	fs.BoolVar(&opts.allowLANAccess, "allow-lan-access", true, "Keep directly connected physical LAN routes outside the exit tunnel when -exit-node is set")
	fs.StringVar(&opts.exitBypass, "exit-bypass", "", "Optional comma-separated IPs or CIDRs to route directly outside -exit-node")
	fs.StringVar(&opts.exitBypassDomains, "exit-bypass-domains", "", "Optional comma-separated domain rules to resolve and route directly outside -exit-node")
	fs.BoolVar(&opts.exitBypassCN, "exit-bypass-cn", false, "Bypass -exit-node for China Mainland domains and IPs")
	fs.StringVar(&opts.exitBypassDNS, "exit-bypass-dns", "", "Optional comma-separated direct DNS servers (IP or IP:port) for bypassed domains")
	fs.StringVar(&opts.tlsCAFile, "tls-ca", os.Getenv("ACKTIER_TLS_CA"), "Optional Root CA PEM file for verifying Control & Relay TLS")
	fs.BoolVar(&opts.allowInsecureHTTP, "insecure-http", false, "Allow plaintext HTTP/Relay to non-loopback server (lab testing only)")
	fs.DurationVar(&opts.controlLeaseTTL, "control-lease-ttl", client.DefaultControlLeaseTTL, "How long to keep the last authorized NetMap without control updates (minimum 1m)")
	trustedDir := strings.TrimSpace(os.Getenv("ACKTIER_TRUSTED_DIR"))
	if trustedDir == "" {
		trustedDir = "auto"
	}
	fs.StringVar(&opts.trustedDir, "trusted-dir", trustedDir, "Signing directory for automatic renewal (auto: trusted-node next to persistent state; empty: disabled)")
	fs.BoolVar(&opts.savedListeners, "saved-listeners", true, "Use listener settings saved through LocalAPI; disable when the host owns listener configuration")
	fs.BoolVar(&opts.liveListeners, "live-listeners", false, "Permit live listener changes when the host owns persistence")
	return fs, opts
}

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

func parseDaemonOptions(args []string) *daemonFlags {
	fs, opts := newDaemonFlagSet()
	if err := parseDaemonOptionsFromFlagSet(fs, opts, args); err != nil {
		log.Fatalf("%v", err)
	}
	return opts
}

func parseDaemonOptionsErr(args []string) (*daemonFlags, error) {
	fs, opts := newDaemonFlagSetWithHandling(flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if err := parseDaemonOptionsFromFlagSet(fs, opts, args); err != nil {
		return nil, err
	}
	return opts, nil
}

func parseDaemonOptionsFromFlagSet(fs *flag.FlagSet, opts *daemonFlags, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments for acktierd daemon: %v", fs.Args())
	}
	cliSet := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		cliSet[f.Name] = true
	})

	cfgPath := strings.TrimSpace(opts.configPath)
	if cfgPath == "" && !cliSet["config"] {
		cfgPath = strings.TrimSpace(os.Getenv("ACKTIER_CONFIG"))
	}
	opts.configPath = cfgPath

	var cfgSet map[string]bool
	if cfgPath != "" {
		var err error
		cfgSet, err = loadDaemonConfigFile(cfgPath, fs, cliSet)
		if err != nil {
			return err
		}
	}

	if err := loadDesktopOptions(opts.statePath, fs); err != nil {
		return fmt.Errorf("load desktop daemon options: %w", err)
	}

	routesConfigured := cliSet["advertise-routes"] || cfgSet["advertise-routes"] ||
		cliSet["advertise-exit-node"] || cfgSet["advertise-exit-node"]
	if routesConfigured {
		routes, err := parseDaemonAdvertisedRoutes(opts.advertiseRoutes, opts.advertiseExitNode)
		if err != nil {
			return err
		}
		opts.parsedAdvertisedRoutes = routes
	}
	opts.allowLANAccessSet = cliSet["allow-lan-access"] || cfgSet["allow-lan-access"]
	opts.exitBypassSet = cliSet["exit-bypass"] || cfgSet["exit-bypass"]
	opts.exitBypassDomainsSet = cliSet["exit-bypass-domains"] || cfgSet["exit-bypass-domains"]
	opts.exitBypassCNSet = cliSet["exit-bypass-cn"] || cfgSet["exit-bypass-cn"]
	opts.exitBypassDNSSet = cliSet["exit-bypass-dns"] || cfgSet["exit-bypass-dns"]

	if opts.exitBypassSet {
		list, err := validateDaemonExitBypass(opts.exitBypass)
		if err != nil {
			return err
		}
		opts.parsedExitBypass = list
	}
	if opts.exitBypassDomainsSet {
		norm, err := cnrules.NormalizeDomainRules(splitCSVList(opts.exitBypassDomains))
		if err != nil {
			return fmt.Errorf("invalid -exit-bypass-domains: %w", err)
		}
		opts.parsedExitBypassDom = norm
	}
	if opts.exitBypassDNSSet {
		list, err := validateDaemonExitBypassDNS(opts.exitBypassDNS)
		if err != nil {
			return err
		}
		opts.parsedExitBypassDNS = list
	}

	if opts.exitForwarding != "auto" && opts.exitForwarding != "userspace" && opts.exitForwarding != "kernel" {
		return fmt.Errorf("invalid -exit-forwarding=%s: expected auto, userspace, or kernel", opts.exitForwarding)
	}
	switch strings.ToLower(strings.TrimSpace(opts.exitUpstreamMode)) {
	case "", "random", "per-flow":
	default:
		return fmt.Errorf("invalid -exit-upstream-mode=%s: expected random or per-flow", opts.exitUpstreamMode)
	}
	if opts.mtu < 1280 || opts.mtu > 65535 {
		return fmt.Errorf("invalid -mtu=%d: expected 1280–65535", opts.mtu)
	}
	if strings.TrimSpace(opts.apiAddr) != "" && !isLoopbackAddr(opts.apiAddr) && !opts.allowRemoteAPI {
		return fmt.Errorf("refusing to bind LocalAPI on non-loopback address %s; bind 127.0.0.1 / ::1", opts.apiAddr)
	}
	return nil
}

func parseDaemonAdvertisedRoutes(routesCSV string, advertiseExit bool) ([]netip.Prefix, error) {
	routes := []netip.Prefix{}
	if strings.TrimSpace(routesCSV) != "" {
		for _, raw := range strings.Split(routesCSV, ",") {
			part := strings.TrimSpace(raw)
			if part == "" {
				continue
			}
			pfx, err := netip.ParsePrefix(part)
			if err != nil {
				return nil, fmt.Errorf("invalid -advertise-routes CIDR %q: %w", part, err)
			}
			routes = append(routes, pfx)
		}
	}
	if advertiseExit {
		routes = append(routes, netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"))
	}
	return routes, nil
}

func (opts *daemonFlags) buildAutoUpOptions(serverURL, authKey string) client.UpOptions {
	var routes []netip.Prefix
	if opts.parsedAdvertisedRoutes != nil {
		routes = make([]netip.Prefix, len(opts.parsedAdvertisedRoutes))
		copy(routes, opts.parsedAdvertisedRoutes)
	}
	var allowLAN *bool
	if opts.allowLANAccessSet {
		v := opts.allowLANAccess
		allowLAN = &v
	}
	var bypass, bypassDomains, bypassDNS []string
	if opts.exitBypassSet {
		bypass = slices.Clone(opts.parsedExitBypass)
	}
	if opts.exitBypassDomainsSet {
		bypassDomains = slices.Clone(opts.parsedExitBypassDom)
	}
	if opts.exitBypassDNSSet {
		bypassDNS = slices.Clone(opts.parsedExitBypassDNS)
	}
	var bypassCN *bool
	if opts.exitBypassCNSet {
		v := opts.exitBypassCN
		bypassCN = &v
	}
	return client.UpOptions{
		ServerURL:         serverURL,
		AuthKey:           authKey,
		Hostname:          opts.hostname,
		AdvertisedRoutes:  routes,
		ExitNode:          opts.exitNode,
		AllowLANAccess:    allowLAN,
		ExitBypass:        bypass,
		ExitBypassDomains: bypassDomains,
		ExitBypassCN:      bypassCN,
		ExitBypassDNS:     bypassDNS,
		RelayMode:         types.RelayMode(opts.relayMode),
		MaxRelayMbps:      opts.maxRelayMbps,
		CanRelay:          opts.canRelay,
		AllowInsecureHTTP: opts.allowInsecureHTTP,
		TrustOnFirstUse:   true,
	}
}

func validateDaemonExitBypass(rawCSV string) ([]string, error) {
	items := splitCSVList(rawCSV)
	for _, item := range items {
		pfx, err := netip.ParsePrefix(item)
		if err != nil {
			if addr, aErr := netip.ParseAddr(item); aErr == nil && addr.Zone() == "" {
				addr = addr.Unmap()
				pfx = netip.PrefixFrom(addr, addr.BitLen())
			}
		}
		if pfx.Bits() <= 0 || pfx.Addr().Is4In6() || types.IsSpecialNonRoutableAddr(pfx.Masked().Addr()) {
			return nil, fmt.Errorf("invalid -exit-bypass IP or CIDR: %q", item)
		}
	}
	return items, nil
}

func validateDaemonExitBypassDNS(rawCSV string) ([]string, error) {
	items := splitCSVList(rawCSV)
	out := make([]string, 0, len(items))
	for _, item := range items {
		if strings.Contains(item, "://") || strings.ContainsAny(item, "/?#") {
			return nil, fmt.Errorf("invalid -exit-bypass-dns server %q", item)
		}
		var (
			ip      netip.Addr
			port    uint16 = 53
			hasPort bool
		)
		if pIP, err := netip.ParseAddr(item); err == nil && pIP.Zone() == "" {
			ip = pIP.Unmap()
		} else if ap, apErr := netip.ParseAddrPort(item); apErr == nil && ap.Addr().Zone() == "" && ap.Port() != 0 {
			ip, port, hasPort = ap.Addr().Unmap(), ap.Port(), true
		} else if host, portStr, splitErr := net.SplitHostPort(item); splitErr == nil {
			p, pErr := strconv.ParseUint(portStr, 10, 16)
			if pErr != nil || p == 0 {
				return nil, fmt.Errorf("invalid -exit-bypass-dns port in %q", item)
			}
			if strings.EqualFold(host, "localhost") {
				ip = netip.AddrFrom4([4]byte{127, 0, 0, 1})
			} else if pHost, hErr := netip.ParseAddr(host); hErr == nil && pHost.Zone() == "" {
				ip = pHost.Unmap()
			}
			port, hasPort = uint16(p), true
		}
		if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) ||
			ip == dns.MagicDNSIPv4 || ip == dns.MagicDNSIPv6 || types.IsOverlayAddr(ip) ||
			(ip == netip.MustParseAddr("127.0.0.53") && port == 53) {
			return nil, fmt.Errorf("invalid -exit-bypass-dns server %q", item)
		}
		if hasPort {
			out = append(out, netip.AddrPortFrom(ip, port).String())
		} else {
			out = append(out, ip.String())
		}
	}
	return out, nil
}

func runDaemon(args []string) {
	asService := service.IsServiceProcess()
	run := func(ctx context.Context) error { return runDaemonLoop(ctx, args, asService) }
	if asService {
		if err := service.RunAsService(run); err != nil {
			log.Fatalf("service execution error: %v", err)
		}
		return
	}

	sigCtx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()
	if err := run(sigCtx); err != nil {
		log.Fatalf("%v", err)
	}
}

func runDaemonLoop(ctx context.Context, args []string, asService bool) error {
	var previous *daemonFlags
	var previousOptions []byte
	var restartError string
	for ctx.Err() == nil {
		opts := parseDaemonOptions(args)
		options := &desktopRuntimeOptions{path: opts.statePath}
		err := serveDaemonWithRestartStatus(ctx, opts, asService, restartError, options)
		if errors.Is(err, errDaemonRestart) {
			previous, previousOptions, restartError = opts, options.previous, ""
			if !options.changed {
				previous = nil
			}
			continue
		}
		if err == nil || previous == nil {
			return err
		}
		// New settings prevented startup. Restore the last running configuration
		// before notifying the requester through the recovered instance.
		path := desktopOptionsPath(previous.statePath)
		var restoreErr error
		if previousOptions == nil {
			restoreErr = os.Remove(path)
		} else {
			restoreErr = writeDesktopOptions(previous.statePath, string(previousOptions))
		}
		if restoreErr != nil {
			return errors.Join(err, restoreErr)
		}
		restartError = err.Error()
		log.Printf("restart failed; restored previous settings: %v", err)
		previous = nil
	}
	return nil
}

func resolveDaemonIPC(opts *daemonFlags) (bindIPC bool, target string, strict bool) {
	raw := strings.TrimSpace(opts.ipcAddr)
	lower := strings.ToLower(raw)
	switch lower {
	case "", "off", "none", "false":
		return false, "", false
	case "auto":
		// Skip global singleton IPC when an isolated custom -api port is passed (e.g. multi-daemon smoke runs).
		api := strings.TrimSpace(opts.apiAddr)
		if api != "" && api != localapi.DefaultAddr {
			return false, "", false
		}
		return true, "", api == ""
	default:
		return true, raw, true
	}
}

func serveDaemon(runCtx context.Context, opts *daemonFlags, asService bool) error {
	return serveDaemonWithRestartStatus(runCtx, opts, asService, "", &desktopRuntimeOptions{path: opts.statePath})
}

func serveDaemonWithRestartStatus(runCtx context.Context, opts *daemonFlags, asService bool, restartError string, options *desktopRuntimeOptions) error {
	if opts.requireJoined {
		if err := requireSavedEnrollment(opts.statePath); err != nil {
			return err
		}
		lock, err := lockExclusiveFile(opts.statePath + ".lock")
		if err != nil {
			return fmt.Errorf("lock node state: %w", err)
		}
		defer lock.Close()
		if err := requireSavedEnrollment(opts.statePath); err != nil {
			return err
		}
	}
	cfg := client.DefaultNodeConfig(opts.statePath)
	cfg.HoldPeerTransport = true
	cfg.TUNMode = client.TUNMode(opts.tunMode)
	cfg.InterfaceName = opts.ifName
	cfg.MTU = opts.mtu
	cfg.ExitForwarding = opts.exitForwarding
	cfg.KernelForwarding = opts.exitForwarding == "kernel"
	if eu := buildDaemonExitUpstreamConfig(opts); eu != nil {
		cfg.ExitUpstream = eu
	}
	cfg.UDPListenAddr = opts.udpAddr
	cfg.TCPListenAddr = opts.tcpAddr
	cfg.HY2ListenAddr = opts.hy2Addr
	cfg.AnyTLSListenAddr = opts.anyTLSAddr
	cfg.UseSavedTransportListeners = opts.savedListeners
	cfg.PersistRuntimeDefaults = options.saveLive
	cfg.AllowLiveTransportListeners = opts.liveListeners
	cfg.EnableUPnP = opts.enableUPnP
	cfg.EnableLANDiscovery = opts.enableLANDis
	cfg.EnablePublicSTUNFallback = opts.enablePublicSTUN
	if raw := strings.TrimSpace(opts.publicSTUNServers); raw != "" {
		for _, item := range strings.Split(raw, ",") {
			if s := strings.TrimSpace(item); s != "" {
				cfg.PublicSTUNServers = append(cfg.PublicSTUNServers, s)
			}
		}
	}
	cfg.TLSCAFile = opts.tlsCAFile
	cfg.AllowInsecureHTTP = opts.allowInsecureHTTP
	cfg.ControlLeaseTTL = opts.controlLeaseTTL
	cfg.RequireOwner = true
	cfg.DeferOwnerCheckUntilUp = true
	cfg.LocalAPIAddr = opts.apiAddr

	node, err := client.NewNode(cfg)
	if err != nil {
		return fmt.Errorf("failed to initialize AckTier node: %w", err)
	}
	defer func() {
		if err := node.Close(); err != nil {
			log.Printf("[acktierd] cleanup: %v", err)
		}
	}()
	if opts.exitBypassSet || opts.exitBypassDomainsSet || opts.exitBypassCNSet || opts.exitBypassDNSSet {
		var initOpts client.ExitNodeOptions
		initOpts.KeepTarget = true
		if opts.exitBypassSet {
			initOpts.Bypass = slices.Clone(opts.parsedExitBypass)
		}
		if opts.exitBypassDomainsSet {
			initOpts.BypassDomains = slices.Clone(opts.parsedExitBypassDom)
		}
		if opts.exitBypassCNSet {
			v := opts.exitBypassCN
			initOpts.BypassCN = &v
		}
		if opts.exitBypassDNSSet {
			initOpts.BypassDNS = slices.Clone(opts.parsedExitBypassDNS)
		}
		if err := node.ApplyExitNodeOptions(initOpts); err != nil {
			return fmt.Errorf("apply exit bypass options: %w", err)
		}
	}

	var logFile *os.File
	writers := []io.Writer{node.LogWriter()}
	if asService {
		logPath := service.DefaultServiceLogPath()
		_ = os.MkdirAll(filepath.Dir(logPath), 0o755)
		if f, fErr := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); fErr == nil {
			logFile = f
			writers = append(writers, f)
		}
	} else {
		writers = append(writers, os.Stderr)
	}
	if logFile != nil {
		defer logFile.Close()
	}
	defer log.SetOutput(log.Writer())
	log.SetOutput(io.MultiWriter(writers...))

	var ipcListener net.Listener
	var ipcURI string
	if bindIPC, ipcTarget, strictIPC := resolveDaemonIPC(opts); bindIPC {
		ln, boundURI, ipcErr := localapi.ListenIPC(ipcTarget)
		if ipcErr != nil {
			if strictIPC {
				return fmt.Errorf("[acktierd] Kernel IPC listen error: %w", ipcErr)
			}
			log.Printf("[acktierd] warning: kernel IPC unavailable (%v); continuing with TCP LocalAPI", ipcErr)
		} else {
			ipcListener = ln
			ipcURI = boundURI
			defer ipcListener.Close()
		}
	}

	var apiListener net.Listener
	var tokFile string
	if strings.TrimSpace(opts.apiAddr) != "" {
		ln, tcpErr := net.Listen("tcp", opts.apiAddr)
		if tcpErr != nil {
			if ipcListener == nil {
				return fmt.Errorf("[acktierd] LocalAPI listen error: %w", tcpErr)
			}
			log.Printf("[acktierd] warning: TCP LocalAPI %s unavailable (%v); continuing on %s", opts.apiAddr, tcpErr, ipcURI)
		} else {
			apiListener = ln
			defer apiListener.Close()
			var tokErr error
			tokFile, tokErr = localapi.WriteTokenFile(opts.apiAddr, node.LocalAPIToken())
			if tokErr != nil {
				log.Printf("[acktierd] warning: failed to write LocalAPI token file: %v", tokErr)
			}
		}
	}
	if ipcListener == nil && apiListener == nil {
		return fmt.Errorf("[acktierd] neither Kernel IPC nor TCP LocalAPI listener is enabled")
	}

	st := node.Status()
	trustedDir := opts.trustedDir
	if trustedDir == "auto" {
		trustedDir = ""
		if opts.statePath != "" {
			trustedDir = filepath.Join(filepath.Dir(opts.statePath), "trusted-node")
		}
	}
	if trustedDir != "" {
		renewCtx, stopRenewal := context.WithCancel(runCtx)
		renewDone := make(chan struct{})
		server := opts.serverURL
		if server == "" {
			server = st.ServerURL
		}
		go func() {
			defer close(renewDone)
			trustednode.WatchRenewalWithOptions(renewCtx, trustedDir, server, opts.tlsCAFile, opts.allowInsecureHTTP)
		}()
		defer func() {
			stopRenewal()
			<-renewDone
		}()
	}
	log.Printf("[acktierd] initialized node %s (TUN=%s, IPC=%s, TCP=%s)", st.SelfNodeKey, st.TUNName, ipcURI, opts.apiAddr)
	if !asService {
		fmt.Println("============================================================")
		fmt.Println(" AckTier Node (acktierd)")
		fmt.Printf(" NodeKey     : %s\n", st.SelfNodeKey)
		fmt.Printf(" TUN Device  : %s\n", st.TUNName)
		fmt.Printf(" Transports  : %v\n", st.ActiveProtocols)
		if ipcURI != "" {
			fmt.Printf(" Kernel IPC  : %s (OS ACL authenticated)\n", ipcURI)
		}
		if apiListener != nil {
			fmt.Printf(" LocalAPI    : http://%s (Bearer token required)\n", opts.apiAddr)
		}
		if tokFile != "" {
			fmt.Printf(" Token File  : %s (owner-only permissions)\n", tokFile)
		}
		fmt.Println("============================================================")
	}

	autoCtx, cancelAutoUp := context.WithCancel(runCtx)
	defer cancelAutoUp()
	autoDone := make(chan struct{})

	savedEnrollment, _ := enrollment.Read(opts.statePath)
	autoServer := strings.TrimSpace(opts.serverURL)
	if autoServer == "" && st.NetworkMode != "decentralized" {
		if st.WantRunning && st.ServerURL != "" {
			autoServer = st.ServerURL
		} else if savedEnrollment.Pending && savedEnrollment.ServerURL != "" {
			autoServer = savedEnrollment.ServerURL
		}
	}
	if autoServer != "" {
		go func() {
			defer close(autoDone)
			authKey := opts.authKey
			autoUpLoop(
				autoCtx,
				15*time.Second,
				2*time.Second,
				30*time.Second,
				func() bool {
					cur := node.Status()
					return cur.State == "Running" || cur.State == "WaitingForControl"
				},
				func(ctx context.Context) (*types.NetMap, error) {
					nm, err := node.Up(ctx, opts.buildAutoUpOptions(autoServer, authKey))
					if errors.Is(err, engine.ErrAwaitingOwner) {
						authKey = ""
					}
					return nm, err
				},
			)
		}()
	} else if st.NetworkMode == "decentralized" && st.WantRunning {
		go func() {
			defer close(autoDone)
			if err := node.ResumeDecentralizedIfConfigured(autoCtx); err != nil {
				log.Printf("[acktierd] decentralized auto-resume failed: %v", err)
			} else {
				ds := node.DecentralizedStatus()
				log.Printf("[acktierd] resumed decentralized mesh %s (admin=%v, policy=v%d)", ds.NetworkID, ds.IsAdmin, ds.PolicyVersion)
			}
		}()
	} else {
		close(autoDone)
	}

	stopAutoUp := func(waitCtx context.Context) {
		cancelAutoUp()
		select {
		case <-autoDone:
		case <-waitCtx.Done():
		}
	}

	handler := wrapLocalAPIHandler(node.LocalAPIHandler(), node.LocalAPIToken(), stopAutoUp)
	lifecycleRequests := make(chan bool, 1)
	handler = withDaemonLifecycle(handler, node.LocalAPIToken(), lifecycleRequests, asService, options, restartError)
	serveErrCh := make(chan error, 2)

	var ipcSrv *http.Server
	if ipcListener != nil {
		ipcSrv = &http.Server{
			Handler: handler,
			ConnContext: func(ctx context.Context, _ net.Conn) context.Context {
				return localapi.WithIPCTrustedConn(ctx)
			},
			ReadHeaderTimeout: 5 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    1 << 15,
		}
		go func() { serveErrCh <- ipcSrv.Serve(ipcListener) }()
	}

	var apiSrv *http.Server
	if apiListener != nil {
		apiSrv = &http.Server{
			Addr:              opts.apiAddr,
			Handler:           handler,
			ReadHeaderTimeout: 5 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    1 << 15,
		}
		go func() { serveErrCh <- apiSrv.Serve(apiListener) }()
	}

	var restart bool
	select {
	case <-runCtx.Done():
	case restart = <-lifecycleRequests:
	case err := <-serveErrCh:
		if err != nil && err != http.ErrServerClosed {
			log.Printf("[acktierd] LocalAPI server exited: %v", err)
		}
	}

	cancelAutoUp()
	<-autoDone
	log.Println("[acktierd] shutting down...")
	if ipcSrv != nil {
		_ = ipcSrv.Close()
	}
	if apiSrv != nil {
		_ = apiSrv.Close()
	}
	if restart {
		return errDaemonRestart
	}
	return nil
}

func isManualControlTransitionPath(path string) bool {
	switch path {
	case "/local/v1/down",
		"/local/v1/up",
		"/local/v1/p2p/init",
		"/local/v1/p2p/join",
		"/local/v1/p2p/recovery/import":
		return true
	default:
		return false
	}
}

func wrapLocalAPIHandler(next http.Handler, token string, onManualControl func(context.Context)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost &&
			isManualControlTransitionPath(r.URL.Path) &&
			localapi.IsAuthorizedRequest(r, token) &&
			onManualControl != nil {
			onManualControl(r.Context())
		}
		next.ServeHTTP(w, r)
	})
}

func autoUpLoop(
	ctx context.Context,
	attemptTimeout time.Duration,
	initialDelay time.Duration,
	maxDelay time.Duration,
	shouldStop func() bool,
	upFn func(context.Context) (*types.NetMap, error),
) {
	if attemptTimeout <= 0 {
		attemptTimeout = 15 * time.Second
	}
	if initialDelay <= 0 {
		initialDelay = 2 * time.Second
	}
	if maxDelay < initialDelay {
		maxDelay = initialDelay
	}
	delay := initialDelay
	for {
		if ctx.Err() != nil {
			return
		}
		if shouldStop != nil && shouldStop() {
			return
		}
		attemptCtx, cancel := context.WithTimeout(ctx, attemptTimeout)
		nm, err := upFn(attemptCtx)
		cancel()
		if err == nil {
			if nm != nil {
				log.Printf("[acktierd] connected! Virtual IPv4: %s", nm.Self.IPv4)
			}
			return
		}
		if ctx.Err() != nil {
			return
		}
		if shouldStop != nil && shouldStop() {
			return
		}
		wait := delay
		if errors.Is(err, engine.ErrAwaitingOwner) {
			wait = 3 * time.Second
			log.Printf("[acktierd] waiting for administrator approval (checking again in %s)", wait)
		} else {
			log.Printf("[acktierd] auto-up failed (retrying in %s): %v", wait, err)
			delay *= 2
			if delay > maxDelay {
				delay = maxDelay
			}
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
