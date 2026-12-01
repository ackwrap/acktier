package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/localapi"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

type daemonFlags struct {
	statePath         string
	apiAddr           string
	allowRemoteAPI    bool
	udpAddr           string
	tcpAddr           string
	hy2Addr           string
	anyTLSAddr        string
	enableUPnP        bool
	enableLANDis      bool
	tunMode           string
	ifName            string
	mtu               int
	exitForwarding    string
	relayMode         string
	maxRelayMbps      float64
	canRelay          bool
	serverURL         string
	authKey           string
	tlsCAFile         string
	allowInsecureHTTP bool
	controlLeaseTTL   time.Duration
	ownerTrust        string
}

func newDaemonFlagSet() (*flag.FlagSet, *daemonFlags) {
	fs := flag.NewFlagSet("acktierd", flag.ExitOnError)
	opts := &daemonFlags{}
	// Keep the existing default path so upgrades reuse the node identity.
	fs.StringVar(&opts.statePath, "state", "./data/acktierd-state.json", "Path to node persistent state")
	fs.StringVar(&opts.apiAddr, "api", localapi.DefaultAddr, "Loopback LocalAPI listen address for CLI & Desktop GUI")
	fs.BoolVar(&opts.allowRemoteAPI, "insecure-remote-api", false, "Allow binding LocalAPI on non-loopback address (UNSAFE)")
	fs.StringVar(&opts.udpAddr, "udp", "0.0.0.0:0", "UDP direct data-plane bind address (empty to disable)")
	fs.StringVar(&opts.tcpAddr, "tcp", "0.0.0.0:0", "TCP direct data-plane bind address (empty to disable)")
	fs.StringVar(&opts.hy2Addr, "hy2", "0.0.0.0:0", "Hysteria 2 direct UDP listener (empty to disable)")
	fs.StringVar(&opts.anyTLSAddr, "anytls", "0.0.0.0:0", "AnyTLS direct TCP listener (empty to disable)")
	fs.BoolVar(&opts.enableUPnP, "upnp", true, "Enable UPnP IGD & NAT-PMP automatic port mapping")
	fs.BoolVar(&opts.enableLANDis, "lan-discovery", true, "Enable L2 LAN peer discovery beacons")
	fs.StringVar(&opts.tunMode, "tun", "auto", "TUN device mode: auto | os | memory")
	fs.StringVar(&opts.ifName, "ifname", tun.DefaultInterfaceName, "System TUN name on Linux and Windows (macOS assigns utunN)")
	fs.IntVar(&opts.mtu, "mtu", tun.DefaultMTU, "Inner tunnel MTU in bytes")
	fs.StringVar(&opts.exitForwarding, "exit-forwarding", "auto", "Gateway forwarding: auto | userspace | kernel (auto prefers Linux kernel forwarding when safe)")
	fs.StringVar(&opts.relayMode, "relay-mode", "auto", "Peer relay mode: auto (public IP auto-enables) | on | off")
	fs.Float64Var(&opts.maxRelayMbps, "relay-max-mbps", 0, "Optional transit relay bandwidth limit in Mbps (0 = unlimited)")
	fs.BoolVar(&opts.canRelay, "can-relay", false, "Force enable peer relay (alias for -relay-mode=on)")
	fs.StringVar(&opts.serverURL, "server", "", "Optional Control Server URL for immediate auto-up")
	fs.StringVar(&opts.authKey, "auth-key", "", "Optional PreAuthKey for unattended registration")
	fs.StringVar(&opts.tlsCAFile, "tls-ca", os.Getenv("ACKTIER_TLS_CA"), "Optional Root CA PEM file for verifying Control & Relay TLS")
	fs.BoolVar(&opts.allowInsecureHTTP, "insecure-http", false, "Allow plaintext HTTP/Relay to non-loopback server (lab testing only)")
	fs.DurationVar(&opts.controlLeaseTTL, "control-lease-ttl", client.DefaultControlLeaseTTL, "How long to keep the last authorized NetMap without control updates (minimum 1m)")
	fs.StringVar(&opts.ownerTrust, "owner-trust", "", "Owner trust.json received from the selected owner (required unless already pinned)")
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

func runDaemon(args []string) {
	fs, opts := newDaemonFlagSet()
	_ = fs.Parse(args)
	if fs.NArg() != 0 {
		log.Fatalf("unexpected positional arguments for acktierd daemon: %v", fs.Args())
	}
	if opts.exitForwarding != "auto" && opts.exitForwarding != "userspace" && opts.exitForwarding != "kernel" {
		log.Fatalf("invalid -exit-forwarding=%s: expected auto, userspace, or kernel", opts.exitForwarding)
	}
	if opts.mtu < 1280 || opts.mtu > 65535 {
		log.Fatalf("invalid -mtu=%d: expected 1280–65535", opts.mtu)
	}
	if !isLoopbackAddr(opts.apiAddr) && !opts.allowRemoteAPI {
		log.Fatalf("refusing to bind LocalAPI on non-loopback address %s; bind 127.0.0.1 / ::1", opts.apiAddr)
	}

	cfg := client.DefaultNodeConfig(opts.statePath)
	cfg.TUNMode = client.TUNMode(opts.tunMode)
	cfg.InterfaceName = opts.ifName
	cfg.MTU = opts.mtu
	cfg.ExitForwarding = opts.exitForwarding
	cfg.KernelForwarding = opts.exitForwarding == "kernel"
	cfg.UDPListenAddr = opts.udpAddr
	cfg.TCPListenAddr = opts.tcpAddr
	cfg.HY2ListenAddr = opts.hy2Addr
	cfg.AnyTLSListenAddr = opts.anyTLSAddr
	cfg.EnableUPnP = opts.enableUPnP
	cfg.EnableLANDiscovery = opts.enableLANDis
	cfg.TLSCAFile = opts.tlsCAFile
	cfg.AllowInsecureHTTP = opts.allowInsecureHTTP
	cfg.ControlLeaseTTL = opts.controlLeaseTTL
	cfg.OwnerTrustFile = opts.ownerTrust
	cfg.RequireOwner = true
	cfg.LocalAPIAddr = opts.apiAddr

	node, err := client.NewNode(cfg)
	if err != nil {
		log.Fatalf("failed to initialize AckTier node: %v", err)
	}
	defer func() {
		if err := node.Close(); err != nil {
			log.Printf("[acktierd] cleanup: %v", err)
		}
	}()

	apiListener, err := net.Listen("tcp", opts.apiAddr)
	if err != nil {
		log.Printf("[acktierd] LocalAPI listen error: %v", err)
		return
	}
	defer apiListener.Close()

	tokFile, tokErr := localapi.WriteTokenFile(opts.apiAddr, node.LocalAPIToken())
	if tokErr != nil {
		log.Printf("[acktierd] warning: failed to write LocalAPI token file: %v", tokErr)
	}

	st := node.Status()
	fmt.Println("============================================================")
	fmt.Println(" AckTier Node (acktierd)")
	fmt.Printf(" NodeKey     : %s\n", st.SelfNodeKey)
	fmt.Printf(" TUN Device  : %s\n", st.TUNName)
	fmt.Printf(" Transports  : %v\n", st.ActiveProtocols)
	fmt.Printf(" LocalAPI    : http://%s (Bearer token required)\n", opts.apiAddr)
	if tokFile != "" {
		fmt.Printf(" Token File  : %s (owner-only permissions)\n", tokFile)
	}
	fmt.Println("============================================================")

	sigCtx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()
	autoCtx, cancelAutoUp := context.WithCancel(sigCtx)
	defer cancelAutoUp()
	autoDone := make(chan struct{})

	if opts.serverURL != "" || (st.WantRunning && st.ServerURL != "") {
		go func() {
			defer close(autoDone)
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
					return node.Up(ctx, client.UpOptions{
						ServerURL:         opts.serverURL,
						AuthKey:           opts.authKey,
						RelayMode:         types.RelayMode(opts.relayMode),
						MaxRelayMbps:      opts.maxRelayMbps,
						CanRelay:          opts.canRelay,
						AllowInsecureHTTP: opts.allowInsecureHTTP,
					})
				},
			)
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

	apiSrv := &http.Server{
		Addr:              opts.apiAddr,
		Handler:           wrapLocalAPIHandler(node.LocalAPIHandler(), node.LocalAPIToken(), stopAutoUp),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       20 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 15,
	}
	apiDone := make(chan error, 1)
	go func() { apiDone <- apiSrv.Serve(apiListener) }()
	select {
	case <-sigCtx.Done():
	case err := <-apiDone:
		if err != http.ErrServerClosed {
			log.Printf("[acktierd] LocalAPI server: %v", err)
		}
	}
	cancelAutoUp()
	<-autoDone
	log.Println("shutting down acktierd...")
	_ = apiSrv.Close()
}

func wrapLocalAPIHandler(next http.Handler, token string, onManualControl func(context.Context)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost &&
			(r.URL.Path == "/local/v1/down" || r.URL.Path == "/local/v1/up") &&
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
		log.Printf("[acktierd] auto-up failed (retrying in %s): %v", delay, err)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		delay *= 2
		if delay > maxDelay {
			delay = maxDelay
		}
	}
}
