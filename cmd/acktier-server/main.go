package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/secfile"
	"github.com/ackwrap/acktier/internal/server/cftunnel"
	"github.com/ackwrap/acktier/internal/server/control"
	"github.com/ackwrap/acktier/internal/server/proxyhdr"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

const defaultAdminListenAddr = "127.0.0.1:8081"

func redactSecret(s string) string {
	if len(s) <= 10 {
		return "[redacted]"
	}
	return s[:10] + "...[redacted]"
}

func defaultCredentialsPath(dataPath string) string {
	if filepath.Clean(dataPath) == filepath.Clean(defaultCenterDB) {
		return "./data/server-credentials.json"
	}
	if dataPath != "" {
		return filepath.Join(filepath.Dir(dataPath), "server-credentials.json")
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		return filepath.Join(cfgDir, "acktier", "server-credentials.json")
	}
	return "./data/server-credentials.json"
}

func defaultManagedSignerPath(dataPath string) string {
	if strings.TrimSpace(dataPath) == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(dataPath), "managed-signer.json")
}

func readPasswordSource(passwordFile string) (string, error) {
	if strings.TrimSpace(passwordFile) != "" {
		raw, err := os.ReadFile(passwordFile)
		if err != nil {
			return "", fmt.Errorf("read admin password file: %w", err)
		}
		pw := strings.TrimRight(string(raw), "\r\n")
		if pw == "" {
			return "", errors.New("admin password file is empty")
		}
		return pw, nil
	}
	if envPw := os.Getenv("ACKTIER_ADMIN_PASSWORD"); envPw != "" {
		return envPw, nil
	}
	return "", nil
}

func resolveProvisionPassword(passwordFile string, deliverGenerated func(string) error) (targetPw, generatedPassword string, err error) {
	explicitPw, err := readPasswordSource(passwordFile)
	if err != nil {
		return "", "", err
	}
	targetPw = explicitPw
	if targetPw == "" {
		b := make([]byte, 18)
		_, _ = rand.Read(b)
		targetPw = "admpw_" + hex.EncodeToString(b)
		generatedPassword = targetPw
		if deliverGenerated != nil {
			if err := deliverGenerated(generatedPassword); err != nil {
				return "", "", err
			}
		}
	}
	return targetPw, generatedPassword, nil
}

func provisionAdminPassword(st *store.FileStore, passwordFile string, forceReset bool, deliverGenerated func(string) error) (generatedPassword string, changed bool, err error) {
	if st.HasAdminPassword() && !forceReset {
		return "", false, nil
	}
	targetPw, genPw, err := resolveProvisionPassword(passwordFile, deliverGenerated)
	if err != nil {
		return "", false, err
	}
	action := "password.init"
	if forceReset {
		action = "password.reset"
	}
	if err := st.SetAdminPassword(targetPw, store.AuditEntry{
		Actor: "local-host", Action: action, Result: "success",
	}); err != nil {
		return "", false, err
	}
	return genPw, true, nil
}

func provisionPlatformAdminPassword(ctx context.Context, ps *store.PlatformStore, st *store.FileStore, username, passwordFile string, forceReset bool, deliverGenerated func(string) error) (generatedPassword string, changed bool, err error) {
	if strings.TrimSpace(username) == "" {
		username = "admin"
	}
	hasUsers := false
	if ps != nil {
		var err error
		hasUsers, err = ps.HasUsers(ctx)
		if err != nil {
			return "", false, err
		}
	}
	if (st.HasAdminPassword() || hasUsers) && !forceReset {
		return "", false, nil
	}
	targetPw, genPw, err := resolveProvisionPassword(passwordFile, deliverGenerated)
	if err != nil {
		return "", false, err
	}
	action := "password.init"
	if forceReset {
		action = "password.reset"
	}
	if strings.EqualFold(username, "admin") {
		if err := st.SetAdminPassword(targetPw, store.AuditEntry{
			Actor: "local-host", Action: action, Result: "success",
		}); err != nil {
			return "", false, err
		}
	}
	if ps != nil {
		if err := syncBootstrapSuperAdmin(ctx, ps, username, targetPw, forceReset); err != nil {
			return "", false, err
		}
	}
	return genPw, true, nil
}

func runResetPasswordCLI(args []string) {
	fs := flag.NewFlagSet("reset-password", flag.ExitOnError)
	configPath := fs.String("config", "", "Optional JSON/JSONC server configuration file path (falls back to ACKTIER_SERVER_CONFIG)")
	dataPath := fs.String("data", defaultCenterDB, "Path to the stopped center's SQLite database")
	dbDriver := fs.String("db-driver", "auto", "Database driver: auto, sqlite, or postgres")
	dbDSN := fs.String("db-dsn", "", "PostgreSQL DSN (defaults to ACKTIER_DATABASE_URL)")
	username := fs.String("username", "admin", "Platform admin username to reset (default: admin)")
	passwordFile := fs.String("admin-password-file", "", "Owner-only file containing the new Web admin password")
	credsFile := fs.String("credentials-file", "", "Owner-only file to write a generated password if no password file/env is supplied")
	_ = fs.Parse(args)
	if _, err := applyServerConfigFlagSet(fs, *configPath); err != nil {
		log.Fatalf("server configuration error: %v", err)
	}

	storageCfg, err := resolveStorageConfig(*dbDriver, *dbDSN, *dataPath)
	if err != nil {
		log.Fatalf("storage configuration error: %v", err)
	}
	targetCreds := *credsFile
	if targetCreds == "" {
		if storageCfg.Driver == "postgres" {
			targetCreds = defaultCredentialsPath("")
		} else {
			targetCreds = defaultCredentialsPath(*dataPath)
		}
	}
	if storageCfg.Driver == "postgres" {
		if err := distinctStatePaths("", targetCreds, *passwordFile); err != nil {
			log.Fatal(err)
		}
		ctx := context.Background()
		ps, err := store.OpenPlatformStore(ctx, storageCfg)
		if err != nil {
			log.Fatalf("open postgres platform store: %v", err)
		}
		defer ps.Close()
		genPw, _, err := provisionPlatformAdminPassword(ctx, ps, ps.DefaultTenant(), *username, *passwordFile, true, func(password string) error {
			return saveInitialCredentials(targetCreds, password, "")
		})
		if err != nil {
			log.Fatalf("reset admin password: %v", err)
		}
		if genPw != "" {
			fmt.Printf("Admin password for %q reset live in PostgreSQL and written to private file: %s\n", *username, targetCreds)
			return
		}
		fmt.Printf("Admin password for %q reset live in PostgreSQL. Active sessions have been invalidated.\n", *username)
		return
	}

	if err := distinctStatePaths(*dataPath, targetCreds, *passwordFile); err != nil {
		log.Fatal(err)
	}
	st, err := store.OpenExistingFileStore(*dataPath)
	if err == nil {
		defer st.Close()
		genPw, _, err := provisionAdminPassword(st, *passwordFile, true, func(password string) error {
			return saveInitialCredentials(targetCreds, password, "")
		})
		if err != nil {
			log.Fatalf("reset admin password: %v", err)
		}
		if genPw != "" {
			fmt.Printf("Admin password reset and written to private file: %s\n", targetCreds)
			return
		}
		fmt.Println("Admin password reset successfully. Start the center and log in with the new password.")
		return
	}
	if errors.Is(err, store.ErrCenterInUse) {
		log.Fatalf("open store: %v", err)
	}
	// Fallback for SQLite databases already migrated to the v1 multi-tenant platform schema.
	if _, statErr := os.Stat(*dataPath); statErr != nil {
		log.Fatalf("open store: %v", err)
	}
	ctx := context.Background()
	ps, perr := store.OpenPlatformStore(ctx, store.PlatformConfig{Driver: "sqlite", DSN: *dataPath})
	if perr != nil {
		log.Fatalf("open store: %v", err)
	}
	defer ps.Close()
	genPw, _, perr := provisionPlatformAdminPassword(ctx, ps, ps.DefaultTenant(), *username, *passwordFile, true, func(password string) error {
		return saveInitialCredentials(targetCreds, password, "")
	})
	if perr != nil {
		log.Fatalf("reset admin password: %v", perr)
	}
	if genPw != "" {
		fmt.Printf("Admin password for %q reset and written to private file: %s\n", *username, targetCreds)
		return
	}
	fmt.Println("Admin password reset successfully. Start the center and log in with the new password.")
}

func saveInitialCredentials(path, password, bootstrapKey string) error {
	payload := map[string]string{"updatedAt": time.Now().UTC().Format(time.RFC3339)}
	if password != "" {
		payload["adminPassword"] = password
	}
	if bootstrapKey != "" {
		payload["bootstrapAuthKey"] = bootstrapKey
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err == nil {
		err = secfile.WritePrivate(path, append(raw, '\n'))
	}
	return err
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "reset-password" {
		runResetPasswordCLI(os.Args[2:])
		return
	}
	if err := runServer(); err != nil {
		log.Fatal(err)
	}
}

func runServer() error {
	var (
		configPath         = flag.String("config", "", "Optional JSON/JSONC server configuration file path (falls back to ACKTIER_SERVER_CONFIG)")
		listenAddr         = flag.String("listen", "127.0.0.1:8080", "Node control & relay listen address (non-loopback requires -tls-cert/-tls-key)")
		adminListenAddr    = flag.String("admin-listen", defaultAdminListenAddr, "Separate Web console & management API listen address (empty disables; 'same' shares -listen behind a reverse proxy)")
		publicURL          = flag.String("public-url", "", "External URL advertised to clients when behind a reverse proxy (e.g. https://vpn.example.com or https://vpn.example.com:8443)")
		stunAddr           = flag.String("stun", "0.0.0.0:3478", "Primary UDP STUN listen address (empty to disable)")
		stunAltAddr        = flag.String("stun-alt", "0.0.0.0:3479", "Secondary UDP STUN listen address for NAT type detection")
		stunPublicHost     = flag.String("stun-public-host", "", "Public host/IP advertised for primary (and default secondary) UDP STUN when -public-url/-public-host points to an HTTP reverse proxy or CDN")
		stunAltPublicHost  = flag.String("stun-alt-public-host", "", "Public IPv4 of the secondary STUN listener when it differs from -public-host")
		publicHost         = flag.String("public-host", "127.0.0.1", "Public host/IP advertised to clients for Relay & STUN")
		trustedProxies     = flag.String("trusted-proxies", "", "Comma-separated trusted reverse proxy IPs/CIDRs (or 'loopback' / 'private') allowed to supply X-Forwarded-* headers")
		disableRelayData   = flag.Bool("disable-relay-data", false, "Disable center data relay while preserving peer signaling")
		allowKeylessJoin   = flag.Bool("allow-keyless-join", true, "Allow devices to request approval without an enrollment code")
		dataPath           = flag.String("data", defaultCenterDB, "Path to persistent SQLite center state (empty for in-memory testing)")
		dbDriver           = flag.String("db-driver", "auto", "Database driver: auto, sqlite, or postgres")
		dbDSN              = flag.String("db-dsn", "", "PostgreSQL DSN (defaults to ACKTIER_DATABASE_URL)")
		masterKeyFile      = flag.String("master-key-file", "", "Path to 32-byte KEK file for multi-tenant signer vault (default: master.key next to -data, or ACKTIER_MASTER_KEY env)")
		baseDomain         = flag.String("base-domain", "", "Optional base domain for subdomain tenant routing (e.g. center.example.com)")
		multiTenantFlag    = flag.Bool("multi-tenant", false, "Enable multi-tenant mode (auto-enabled for PostgreSQL, -base-domain, or multiple tenants)")
		centerNodeEnabled  = flag.Bool("center-node", true, "Join new persistent networks as the first member using the system TUN")
		passwordFile       = flag.String("admin-password-file", "", "Owner-only file containing the Web admin password (overrides ACKTIER_ADMIN_PASSWORD)")
		resetPassword      = flag.Bool("reset-admin-password", false, "Reset the Web admin password on startup and invalidate prior sessions")
		delegateController = flag.String("delegate-controller", "", "Optional controller-trust.json file to enable signed controller API delegation")
		tlsCert            = flag.String("tls-cert", "", "TLS server certificate PEM file (enables HTTPS + TLS Relay with automatic hot-reload)")
		tlsKey             = flag.String("tls-key", "", "TLS server private key PEM file")
		acmeHosts          = flag.String("acme-hosts", "", "Comma-separated public IP(s) and/or domain(s) for built-in ACME auto-TLS (IPs automatically use Let's Encrypt shortlived profile)")
		acmeEmail          = flag.String("acme-email", "", "Optional contact email for ACME account registration")
		acmeHTTPAddr       = flag.String("acme-http", "", "Optional HTTP-01 challenge listen address (e.g. :80) for built-in ACME")
		acmeALPNAddr       = flag.String("acme-tls-alpn", "", "Optional dedicated TLS-ALPN-01 listen address (e.g. :443) when -listen is not on port 443")
		acmeProfile        = flag.String("acme-profile", "", "Optional ACME certificate profile override (default: auto, uses 'shortlived' for IP certificates)")
		acmeStaging        = flag.Bool("acme-staging", false, "Use Let's Encrypt staging directory for ACME testing")
		acmeDirectory      = flag.String("acme-directory", "", "Optional custom ACME directory URL (overrides default Let's Encrypt URL)")
		acmeCacheDir       = flag.String("acme-cache-dir", "", "Directory to persist ACME account key and certificates (default: <dir-of--data>/acme)")
		insecureHTTP       = flag.Bool("insecure-http", false, "Allow plaintext HTTP on non-loopback node listener (NEVER enables remote plaintext Web admin)")
		credsFile          = flag.String("credentials-file", "", "Owner-only file path to write generated initial credentials")
		printCreds         = flag.Bool("print-credentials", false, "Print generated bootstrap AuthKey to stdout (local debugging only; passwords are never printed)")
		managedOwner       = flag.Bool("managed-owner", false, "Initialize center-managed signing without using Web setup")
		managedSigner      = flag.String("managed-signer", "", "Optional owner-only path for the center-managed signing key (default: managed-signer.json next to -data)")
		cfTunnelToken      = flag.String("cf-tunnel-token", "", "Cloudflare Named Tunnel token (defaults to ACKTIER_CF_TUNNEL_TOKEN; requires -public-host)")
		cfQuickTunnel      = flag.Bool("cf-quick-tunnel", false, "Start an ephemeral Cloudflare Quick Tunnel (https://*.trycloudflare.com) to the node listener without needing a VPS or domain")
		cfBinary           = flag.String("cf-cloudflared-bin", "", "Optional path to cloudflared executable (empty searches PATH and <data-dir>/bin)")
		cfAutoDownload     = flag.Bool("cf-auto-download", true, "Automatically download official cloudflared into <data-dir>/bin when CF Tunnel is enabled and cloudflared is not installed")
	)
	flag.Parse()
	effectiveSet, err := applyServerConfigFlagSet(flag.CommandLine, *configPath)
	if err != nil {
		return err
	}
	cliCFToken := strings.TrimSpace(os.Getenv("ACKTIER_CF_TUNNEL_TOKEN"))
	if effectiveSet["cf-tunnel-token"] {
		cliCFToken = strings.TrimSpace(*cfTunnelToken)
	}
	explicitCenterNode := effectiveSet["center-node"]
	explicitMasterKeyFile := effectiveSet["master-key-file"]
	explicitPublicHost := effectiveSet["public-host"]

	tp, err := proxyhdr.ParseTrustedProxies(*trustedProxies)
	if err != nil {
		log.Fatalf("invalid -trusted-proxies: %v", err)
	}
	if strings.TrimSpace(*publicURL) != "" {
		if _, _, _, _, err := parsePublicURL(*publicURL); err != nil {
			log.Fatalf("invalid -public-url: %v", err)
		}
	}

	storageCfg, err := resolveStorageConfig(*dbDriver, *dbDSN, *dataPath)
	if err != nil {
		log.Fatalf("storage configuration error: %v", err)
	}

	tlsAdminAddr := strings.TrimSpace(*adminListenAddr)
	if strings.EqualFold(tlsAdminAddr, "same") {
		tlsAdminAddr = ""
	}
	tlsSetup, err := setupServerTLS(tlsOptions{
		certFile:      *tlsCert,
		keyFile:       *tlsKey,
		acmeHosts:     *acmeHosts,
		acmeEmail:     *acmeEmail,
		acmeHTTPAddr:  *acmeHTTPAddr,
		acmeALPNAddr:  *acmeALPNAddr,
		acmeProfile:   *acmeProfile,
		acmeStaging:   *acmeStaging,
		acmeDirectory: *acmeDirectory,
		acmeCacheDir:  *acmeCacheDir,
		listenAddr:    *listenAddr,
		adminAddr:     tlsAdminAddr,
		dataPath:      *dataPath,
	})
	if err != nil {
		log.Fatalf("TLS configuration error: %v", err)
	}
	defer tlsSetup.close()
	useTLS := tlsSetup.enabled
	lnPolicy, err := validateReverseProxyListeners(*listenAddr, *adminListenAddr, useTLS, *insecureHTTP, tp)
	if err != nil {
		log.Fatal(err)
	}

	sqliteStatePath := ""
	if storageCfg.Driver == "sqlite" {
		sqliteStatePath = storageCfg.DSN
	}
	targetCreds := *credsFile
	if targetCreds == "" {
		targetCreds = defaultCredentialsPath(sqliteStatePath)
	}
	targetManagedSigner := strings.TrimSpace(*managedSigner)
	if targetManagedSigner == "" {
		targetManagedSigner = defaultManagedSignerPath(sqliteStatePath)
	}
	if err := distinctStatePaths(sqliteStatePath, targetCreds, *passwordFile); err != nil {
		log.Fatal(err)
	}
	if targetManagedSigner != "" {
		if err := distinctStatePaths(sqliteStatePath, targetManagedSigner, *passwordFile); err != nil {
			log.Fatal(err)
		}
		if err := distinctStatePaths("", targetManagedSigner, targetCreds); err != nil {
			log.Fatal(err)
		}
	}

	rootCtx, stopRoot := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopRoot()

	ps, err := store.OpenPlatformStore(rootCtx, storageCfg)
	if err != nil {
		log.Fatalf("failed to open platform store (%s): %v", storageCfg.Driver, err)
	}
	defer ps.Close()
	st := ps.DefaultTenant()
	if st == nil {
		log.Fatal("platform store has no default tenant")
	}

	keyVault, vaultSummary, err := openMasterKeyVault(*masterKeyFile, sqliteStatePath, storageCfg.Driver, explicitMasterKeyFile)
	if err != nil {
		log.Fatalf("failed to open master key vault: %v", err)
	}

	tenants, err := ps.ListTenants(rootCtx)
	if err != nil {
		log.Fatalf("failed to list tenants: %v", err)
	}
	multiTenant := *multiTenantFlag || storageCfg.Driver == "postgres" || strings.TrimSpace(*baseDomain) != "" || len(tenants) > 1
	centerNodeActive := *centerNodeEnabled
	if multiTenant {
		if !explicitCenterNode {
			centerNodeActive = false
		} else if centerNodeActive {
			log.Printf("[server] warning: -center-node is bound strictly to the default tenant (%s) in multi-tenant mode", ps.DefaultTenantID())
		}
	}

	var localNode *centerNode
	var centerNodeKey types.PublicKey
	if centerNodeActive && sqliteStatePath != "" {
		localNode, err = prepareCenterNode(sqliteStatePath)
		if err != nil {
			log.Fatalf("failed to prepare the center node: %v", err)
		}
		centerNodeKey = localNode.key
	}
	generatedAdminPw, _, err := provisionPlatformAdminPassword(rootCtx, ps, st, "admin", *passwordFile, *resetPassword, func(password string) error {
		return saveInitialCredentials(targetCreds, password, "")
	})
	if err != nil {
		log.Fatalf("failed to configure Web admin password: %v", err)
	}

	nodeListener, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Fatalf("node server listen error: %v", err)
	}
	defer nodeListener.Close()
	var adminListener net.Listener
	if lnPolicy.hasSeparateAdmin {
		adminListener, err = net.Listen("tcp", lnPolicy.adminListenAddr)
		if err != nil {
			log.Fatalf("admin server listen error: %v", err)
		}
		defer adminListener.Close()
	}
	originHost, httpPort, _ := net.SplitHostPort(nodeListener.Addr().String())
	ext, err := resolveExternalEndpoints(externalEndpointOptions{
		publicURL:          *publicURL,
		publicHost:         *publicHost,
		explicitPublicHost: explicitPublicHost,
		stunPublicHost:     *stunPublicHost,
		stunAltPublicHost:  *stunAltPublicHost,
		listenPort:         httpPort,
		listenTLS:          useTLS,
	})
	if err != nil {
		log.Fatalf("invalid external endpoint configuration: %v", err)
	}
	advPublicHost := ext.publicHost
	advRelayAddr := ext.relayAddr
	relayUseTLS := ext.relayUseTLS
	cliCFControlled := cliCFToken != "" || *cfQuickTunnel
	if cliCFToken != "" && *cfQuickTunnel {
		log.Fatalf("Cloudflare Tunnel configuration error: -cf-tunnel-token and -cf-quick-tunnel are mutually exclusive")
	}

	originScheme := "http"
	if useTLS {
		originScheme = "https"
	}
	if originHost == "::" {
		originHost = "::1"
	} else if originHost == "0.0.0.0" {
		originHost = "127.0.0.1"
	}
	cfOriginURL := fmt.Sprintf("%s://%s", originScheme, net.JoinHostPort(originHost, httpPort))
	cfDownloadDir := filepath.Join(filepath.Dir(defaultCenterDB), "bin")
	if sqliteStatePath != "" {
		cfDownloadDir = filepath.Join(filepath.Dir(sqliteStatePath), "bin")
	}

	var advSTUNAddr, advSTUNAltAddr string
	var stunConn, stunAltConn net.PacketConn
	if !cliCFControlled && *stunAddr != "" {
		uConn, err := net.ListenPacket("udp", *stunAddr)
		if err != nil {
			log.Fatalf("failed to bind primary STUN UDP %s: %v", *stunAddr, err)
		}
		stunConn = uConn
		_, sPort, _ := net.SplitHostPort(uConn.LocalAddr().String())
		advSTUNAddr = net.JoinHostPort(ext.stunHost, sPort)
	}
	if !cliCFControlled && *stunAltAddr != "" {
		uAlt, err := net.ListenPacket("udp", *stunAltAddr)
		if err == nil {
			stunAltConn = uAlt
			_, sAltPort, _ := net.SplitHostPort(uAlt.LocalAddr().String())
			advSTUNAltAddr = net.JoinHostPort(ext.stunAltHost, sAltPort)
		}
	}
	startSTUNLoops(stunConn, stunAltConn, ext.stunAltHost != "" && ext.stunAltHost != ext.stunHost)

	ctrl := control.NewServer(control.Config{
		PublicHost:         advPublicHost,
		RelayAddr:          advRelayAddr,
		STUNAddr:           advSTUNAddr,
		STUNAltAddr:        advSTUNAltAddr,
		UseTLS:             relayUseTLS,
		TrustedProxies:     tp,
		RequireOwner:       true,
		CenterNodeKey:      centerNodeKey,
		DisableKeylessJoin: !*allowKeylessJoin,
		DisableRelayData:   *disableRelayData,
		ManagedSignerPath:  targetManagedSigner,
		Platform:           ps,
		Vault:              keyVault,
		BaseDomain:         strings.TrimSpace(*baseDomain),
		MultiTenant:        multiTenant,
	}, st)
	defer ctrl.Close()
	if err := ctrl.SyncTenantQuotas(rootCtx); err != nil {
		return fmt.Errorf("load relay quotas: %w", err)
	}

	cfSvc := cftunnel.NewService(cftunnel.ServiceConfig{
		TargetURL:        cfOriginURL,
		Binary:           *cfBinary,
		DownloadDir:      cfDownloadDir,
		CLIControlled:    cliCFControlled,
		OnEndpointChange: ctrl.SetCFTunnelEndpoint,
	})
	defer func() { _ = cfSvc.Close() }()
	ctrl.SetCFTunnelController(cfSvc)

	if err := ctrl.LoadManagedSigner(); err != nil {
		log.Fatalf("failed to load managed signer: %v", err)
	}
	if ctrl.OwnerMode() == "external" {
		log.Fatal("this database uses the removed offline Owner mode; select a new -data path")
	}
	if *managedOwner || (!lnPolicy.shareAdminListener && !lnPolicy.hasSeparateAdmin && ctrl.OwnerMode() == "unbound") {
		switch ctrl.OwnerMode() {
		case "unbound":
			if _, _, err := ctrl.InitializeManagedOwner(netip.Prefix{}, netip.Addr{}, "local-host"); err != nil {
				log.Fatalf("failed to initialize managed owner mode: %v", err)
			}
		case "trusted-node", "trusted-node-waiting":
			log.Fatal("the center is configured for trusted node mode; cannot enable -managed-owner")
		}
	}
	if *delegateController != "" {
		if ctrl.OwnerMode() == "trusted-node" || ctrl.OwnerMode() == "trusted-node-waiting" {
			log.Fatal("controller delegation is unavailable in trusted node mode")
		}
		if err := configureDelegation(st, *delegateController); err != nil {
			log.Fatal(err)
		}
	}

	var savedCredsPath, bootstrapKey string
	if generatedAdminPw != "" {
		savedCredsPath = targetCreds
	}
	if ctrl.ManagedOwnerEnabled() && len(st.ListPreAuthKeys()) == 0 {
		pak, err := ctrl.CreateEnrollmentKey("bootstrap-default", false, false, nil, 24*time.Hour)
		if err == nil {
			bootstrapKey = pak.Key
			if err := saveInitialCredentials(targetCreds, generatedAdminPw, bootstrapKey); err == nil {
				savedCredsPath = targetCreds
			} else {
				log.Printf("[security] failed to write bootstrap credentials file %s: %v", targetCreds, err)
			}
		}
	}

	newHTTPServer := func(addr string, handler http.Handler) *http.Server {
		return &http.Server{
			Addr:              addr,
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       20 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    1 << 16,
			TLSConfig:         tlsSetup.tlsConfig.Clone(),
		}
	}

	nodeHandler, adminHandler := buildServerHandlers(ctrl, lnPolicy, tp)
	nodeSrv := newHTTPServer(*listenAddr, nodeHandler)
	var adminSrv *http.Server
	if adminHandler != nil {
		adminSrv = newHTTPServer(lnPolicy.adminListenAddr, adminHandler)
	}

	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	savedCF, hasPlatformCF := ps.CFTunnel()
	if !hasPlatformCF {
		savedCF = st.CFTunnel()
	}
	if cliCFControlled {
		settings := cftunnel.Settings{Mode: "named", Token: cliCFToken, PublicHost: advPublicHost, AutoDownload: *cfAutoDownload}
		if *cfQuickTunnel {
			settings.Mode = "quick"
		}
		if _, err := cfSvc.Apply(rootCtx, settings); err != nil {
			return fmt.Errorf("failed to start Cloudflare Tunnel: %w", err)
		}
	} else if savedCF.Mode != "off" {
		if _, err := cfSvc.Apply(rootCtx, cftunnel.Settings{
			Mode: savedCF.Mode, Token: savedCF.Token, PublicHost: savedCF.PublicHost,
			AutoDownload: savedCF.AutoDownload, UpdatedAt: savedCF.UpdatedAt,
		}); err != nil {
			log.Printf("[cftunnel] failed to restore saved %s tunnel: %v", savedCF.Mode, err)
		}
	}
	cfStatus := cfSvc.Status()
	bannerRelayAddr := advRelayAddr
	bannerUseTLS := relayUseTLS
	bannerSTUNAddr := advSTUNAddr
	bannerSTUNAltAddr := advSTUNAltAddr
	if cfStatus.Running && cfStatus.PublicHost != "" {
		bannerRelayAddr = net.JoinHostPort(cfStatus.PublicHost, "443")
		bannerUseTLS = true
		bannerSTUNAddr = ""
		bannerSTUNAltAddr = ""
	}
	fmt.Println("============================================================")
	fmt.Printf(" AckTier Control & Relay Server\n")
	fmt.Printf(" Node %s/Relay  : %s (advertised: %s, tls=%v)\n", strings.ToUpper(scheme), *listenAddr, bannerRelayAddr, bannerUseTLS)
	if cfStatus.Running {
		if cfStatus.Mode == "quick" && cfStatus.PublicURL != "" {
			fmt.Printf(" Cloudflare Tunnel : %s (Quick Tunnel, clients auto-use public STUN)\n", cfStatus.PublicURL)
		} else {
			fmt.Printf(" Cloudflare Tunnel : Named Tunnel active (advertised relay: %s, clients auto-use public STUN)\n", bannerRelayAddr)
		}
	}
	if tlsSetup.summary != "" {
		fmt.Printf(" TLS Mode          : %s\n", tlsSetup.summary)
	}
	if tp != nil && tp.Enabled() {
		fmt.Printf(" Trusted Proxies   : %s\n", tp.String())
	}
	if *disableRelayData {
		fmt.Println(" Center Relay      : signaling only")
	}
	fmt.Printf(" Storage Driver    : %s", storageCfg.Driver)
	if sqliteStatePath != "" {
		fmt.Printf(" (%s)", sqliteStatePath)
	}
	fmt.Println()
	if multiTenant {
		fmt.Printf(" Multi-Tenant Mode : enabled (%d tenants, vault=%s)\n", len(tenants), vaultSummary)
		if strings.TrimSpace(*baseDomain) != "" {
			fmt.Printf(" Base Domain       : %s\n", strings.TrimSpace(*baseDomain))
		}
	}
	if localNode != nil {
		fmt.Printf(" Embedded node key : %s (joins when included in the signed policy)\n", centerNodeKey.String())
	}
	fmt.Printf(" Admin Console     : %s\n", formatAdminConsoleBanner(lnPolicy, scheme, *listenAddr, ext.publicBaseURL))
	if trust, pinned := st.OwnerTrust(); pinned {
		fmt.Printf(" Owner Network     : %s (mode=%s)\n", trust.NetworkID(), ctrl.OwnerMode())
		if ctrl.ManagedOwnerEnabled() && targetManagedSigner != "" && !multiTenant {
			fmt.Printf(" Managed Signer    : %s (owner-only permissions)\n", targetManagedSigner)
		}
	} else {
		fmt.Println(" Owner Network     : awaiting Web setup (node admission is paused)")
	}
	if bannerSTUNAddr != "" {
		fmt.Printf(" Listen UDP STUN   : %s / alt %s\n", bannerSTUNAddr, bannerSTUNAltAddr)
	}
	if bootstrapKey != "" {
		if *printCreds {
			fmt.Printf(" Bootstrap AuthKey : %s\n", bootstrapKey)
		} else {
			fmt.Printf(" Bootstrap AuthKey : %s\n", redactSecret(bootstrapKey))
		}
	}
	if savedCredsPath != "" {
		fmt.Printf(" Credentials File  : %s (owner-only permissions)\n", savedCredsPath)
	}
	fmt.Println("============================================================")

	serveErrs := make(chan error, 2)
	serve := func(name string, srv *http.Server, listener net.Listener) {
		var serveErr error
		if useTLS {
			serveErr = srv.ServeTLS(listener, "", "")
		} else {
			serveErr = srv.Serve(listener)
		}
		if serveErr != nil && serveErr != http.ErrServerClosed {
			serveErrs <- fmt.Errorf("%s: %w", name, serveErr)
		}
	}
	go serve("node server", nodeSrv, nodeListener)
	if adminSrv != nil {
		go serve("admin server", adminSrv, adminListener)
	}
	tlsSetup.startBackground(rootCtx)
	ctrl.StartManagedRenewalLoop(rootCtx)
	var nodeDone chan struct{}
	if localNode != nil {
		nodeDone = make(chan struct{})
		go func() {
			defer close(nodeDone)
			if err := localNode.run(rootCtx, ctrl, st, client.TUNSystem); err != nil {
				log.Printf("[center-node] %v", err)
			}
		}()
	}

	var serverErr error
	select {
	case <-rootCtx.Done():
	case serverErr = <-serveErrs:
	}
	log.Println("shutting down acktier-server...")
	stopRoot()
	_ = cfSvc.Close()
	if nodeDone != nil {
		<-nodeDone
	}
	if stunConn != nil {
		_ = stunConn.Close()
	}
	if stunAltConn != nil {
		_ = stunAltConn.Close()
	}
	if adminSrv != nil {
		_ = adminSrv.Close()
	}
	_ = nodeSrv.Close()
	return serverErr
}

func configureDelegation(st *store.FileStore, path string) error {
	var ct owner.ControllerTrust
	if err := owner.ReadJSON(path, owner.MaxTrust, &ct); err != nil {
		return fmt.Errorf("read controller trust: %w", err)
	}
	if _, err := st.EnableControllerDelegation(ct); err != nil {
		return fmt.Errorf("enable controller delegation: %w", err)
	}
	return nil
}
