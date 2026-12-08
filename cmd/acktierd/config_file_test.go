package main

import (
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func writeTempConfig(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}
	return p
}

func TestDaemonConfigJSONCAndAllFields(t *testing.T) {
	t.Setenv("ACKTIER_CONFIG", "")
	statePath := filepath.ToSlash(filepath.Join(t.TempDir(), "custom-state.json"))
	trustedPath := filepath.ToSlash(filepath.Join(t.TempDir(), "trusted"))
	caPath := filepath.ToSlash(filepath.Join(t.TempDir(), "ca.pem"))

	// Include UTF-8 BOM, // line comments, /* */ block comments, trailing commas,
	// and URLs containing "//" and "/*" inside double-quoted strings.
	jsonc := "\xef\xbb\xbf" + `{
  // Core daemon paths & API
  "state": "` + statePath + `",
  "requireJoined": true,
  "ipc": "off",
  "api": "127.0.0.1:41999",
  "insecureRemoteApi": false,

  /* Direct peer listeners
     spanning multiple lines */
  "udp": "127.0.0.1:50001",
  "tcp": "127.0.0.1:50002",
  "hy2": "127.0.0.1:50003",
  "anytls": "127.0.0.1:50004",
  "upnp": false,
  "lanDiscovery": false,
  "publicStun": false,
  "stunServers": ["stun1.example.com:3478", "stun2.example.com:3478",],

  // Interface & gateway
  "tun": "memory",
  "ifname": "ack0",
  "mtu": 1380,
  "exitForwarding": "userspace",
  "exitUpstream": ["socks5://u:p@127.0.0.1:1080", "socks5://127.0.0.1:1081"],
  "sub2proxy": "http://127.0.0.1:38470/feed/*keep-in-string*/",
  "exitUpstreamMode": "per-flow",
  "exitUpstreamDns": "9.9.9.9:53, 1.0.0.1:53",

  // Relay & control auto-up (URLs with // MUST stay intact!)
  "relayMode": "on",
  "relayMaxMbps": 125.5,
  "canRelay": true,
  "server": "https://vpn.example.com:15662", // trailing comment after URL
  "authKey": "pak_secret_/*not_a_comment*/_//ok",
  "hostname": "edge-gw-01",
  "advertiseRoutes": ["192.168.10.0/24", "10.20.0.0/16",],
  "advertiseExitNode": true,
  "exitNode": "hk-exit-01",
  "allowLanAccess": false,
  "exitBypass": ["1.2.4.8", "223.5.5.0/24"],
  "exitBypassDomains": ["*.bilibili.com", ".cn", "full:ip.cn", "keyword:baidu"],
  "exitBypassCn": true,
  "exitBypassDns": ["223.5.5.5", "119.29.29.29:53"],
  "tlsCa": "` + caPath + `",
  "insecureHttp": true,
  "controlLeaseTtl": "6h30m",
  "trustedDir": "` + trustedPath + `",
  "savedListeners": false,
  "liveListeners": true, // trailing comma before closing brace
}`
	cfgFile := writeTempConfig(t, "acktierd.jsonc", jsonc)
	opts, err := parseDaemonOptionsErr([]string{"-config", cfgFile})
	if err != nil {
		t.Fatalf("parseDaemonOptionsErr failed: %v", err)
	}

	if opts.statePath != statePath || !opts.requireJoined || opts.ipcAddr != "off" {
		t.Fatalf("core path/ipc mismatch: %+v", opts)
	}
	if opts.apiAddr != "127.0.0.1:41999" || opts.allowRemoteAPI {
		t.Fatalf("api mismatch: %+v", opts)
	}
	if opts.udpAddr != "127.0.0.1:50001" || opts.tcpAddr != "127.0.0.1:50002" ||
		opts.hy2Addr != "127.0.0.1:50003" || opts.anyTLSAddr != "127.0.0.1:50004" {
		t.Fatalf("transport listeners mismatch: %+v", opts)
	}
	if opts.enableUPnP || opts.enableLANDis || opts.enablePublicSTUN {
		t.Fatalf("expected discovery booleans false: %+v", opts)
	}
	if opts.publicSTUNServers != "stun1.example.com:3478,stun2.example.com:3478" {
		t.Fatalf("stunServers = %q", opts.publicSTUNServers)
	}
	if opts.tunMode != "memory" || opts.ifName != "ack0" || opts.mtu != 1380 || opts.exitForwarding != "userspace" {
		t.Fatalf("tun/forwarding mismatch: %+v", opts)
	}
	if opts.exitUpstream != "socks5://u:p@127.0.0.1:1080,socks5://127.0.0.1:1081" {
		t.Fatalf("exitUpstream = %q", opts.exitUpstream)
	}
	if opts.sub2ProxyURL != "http://127.0.0.1:38470/feed/*keep-in-string*/" {
		t.Fatalf("sub2proxy = %q (comment markers inside string must not be stripped)", opts.sub2ProxyURL)
	}
	if opts.exitUpstreamMode != "per-flow" || opts.exitUpstreamDNS != "9.9.9.9:53,1.0.0.1:53" {
		t.Fatalf("exitUpstreamMode/DNS mismatch: mode=%q dns=%q", opts.exitUpstreamMode, opts.exitUpstreamDNS)
	}
	if opts.relayMode != "on" || opts.maxRelayMbps != 125.5 || !opts.canRelay {
		t.Fatalf("relay mismatch: %+v", opts)
	}
	if opts.serverURL != "https://vpn.example.com:15662" {
		t.Fatalf("serverURL = %q (// inside string must not be stripped)", opts.serverURL)
	}
	if opts.authKey != "pak_secret_/*not_a_comment*/_//ok" || opts.hostname != "edge-gw-01" {
		t.Fatalf("authKey/hostname mismatch: authKey=%q hostname=%q", opts.authKey, opts.hostname)
	}
	if opts.exitNode != "hk-exit-01" || opts.allowLANAccess || !opts.allowLANAccessSet {
		t.Fatalf("exitNode/allowLanAccess mismatch: exitNode=%q allowLAN=%v set=%v", opts.exitNode, opts.allowLANAccess, opts.allowLANAccessSet)
	}
	if opts.tlsCAFile != caPath || !opts.allowInsecureHTTP || opts.controlLeaseTTL != 6*time.Hour+30*time.Minute {
		t.Fatalf("tls/lease mismatch: %+v", opts)
	}
	if opts.trustedDir != trustedPath || opts.savedListeners || !opts.liveListeners {
		t.Fatalf("trustedDir/listeners mismatch: %+v", opts)
	}

	upOpts := opts.buildAutoUpOptions(opts.serverURL, opts.authKey)
	wantRoutes := []netip.Prefix{
		netip.MustParsePrefix("192.168.10.0/24"),
		netip.MustParsePrefix("10.20.0.0/16"),
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("::/0"),
	}
	if !reflect.DeepEqual(upOpts.AdvertisedRoutes, wantRoutes) {
		t.Fatalf("AdvertisedRoutes = %v, want %v", upOpts.AdvertisedRoutes, wantRoutes)
	}
	if upOpts.AllowLANAccess == nil || *upOpts.AllowLANAccess != false {
		t.Fatalf("AllowLANAccess = %v, want false pointer", upOpts.AllowLANAccess)
	}
	if upOpts.ExitNode != "hk-exit-01" {
		t.Fatalf("ExitNode = %q, want hk-exit-01", upOpts.ExitNode)
	}
	if !reflect.DeepEqual(upOpts.ExitBypass, []string{"1.2.4.8", "223.5.5.0/24"}) {
		t.Fatalf("ExitBypass = %v", upOpts.ExitBypass)
	}
	if !reflect.DeepEqual(upOpts.ExitBypassDomains, []string{"bilibili.com", ".cn", "full:ip.cn", "keyword:baidu"}) {
		t.Fatalf("ExitBypassDomains = %v", upOpts.ExitBypassDomains)
	}
	if upOpts.ExitBypassCN == nil || !*upOpts.ExitBypassCN {
		t.Fatalf("ExitBypassCN = %v, want true", upOpts.ExitBypassCN)
	}
	if !reflect.DeepEqual(upOpts.ExitBypassDNS, []string{"223.5.5.5", "119.29.29.29:53"}) {
		t.Fatalf("ExitBypassDNS = %v", upOpts.ExitBypassDNS)
	}
}

func TestDaemonConfigSchemaCoversEveryFlag(t *testing.T) {
	fs, _ := newDaemonFlagSet()
	flagCount := 0
	fs.VisitAll(func(f *flag.Flag) {
		if f.Name == "config" {
			return
		}
		flagCount++
	})
	structFields := reflect.TypeOf(daemonConfigFile{}).NumField()
	if structFields != flagCount {
		t.Fatalf("daemonConfigFile has %d fields, but newDaemonFlagSet has %d non-config flags", structFields, flagCount)
	}
}

func TestStringOrSliceFormats(t *testing.T) {
	t.Run("comma-separated string", func(t *testing.T) {
		cfgFile := writeTempConfig(t, "str.json", `{
			"advertiseRoutes": "192.168.1.0/24, 10.0.0.0/8",
			"stunServers": "stun.a.net:3478,stun.b.net:3478"
		}`)
		opts, err := parseDaemonOptionsErr([]string{"-config", cfgFile})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if opts.advertiseRoutes != "192.168.1.0/24,10.0.0.0/8" {
			t.Fatalf("advertiseRoutes = %q", opts.advertiseRoutes)
		}
		if opts.publicSTUNServers != "stun.a.net:3478,stun.b.net:3478" {
			t.Fatalf("publicSTUNServers = %q", opts.publicSTUNServers)
		}
		want := []netip.Prefix{
			netip.MustParsePrefix("192.168.1.0/24"),
			netip.MustParsePrefix("10.0.0.0/8"),
		}
		if !reflect.DeepEqual(opts.parsedAdvertisedRoutes, want) {
			t.Fatalf("parsedAdvertisedRoutes = %v, want %v", opts.parsedAdvertisedRoutes, want)
		}
	})

	t.Run("JSON string array", func(t *testing.T) {
		cfgFile := writeTempConfig(t, "arr.json", `{
			"advertiseRoutes": ["192.168.1.0/24", "10.0.0.0/8"],
			"exitUpstream": ["socks5://127.0.0.1:1080", "socks5://127.0.0.1:1081"]
		}`)
		opts, err := parseDaemonOptionsErr([]string{"-config", cfgFile})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if opts.advertiseRoutes != "192.168.1.0/24,10.0.0.0/8" {
			t.Fatalf("advertiseRoutes = %q", opts.advertiseRoutes)
		}
		if opts.exitUpstream != "socks5://127.0.0.1:1080,socks5://127.0.0.1:1081" {
			t.Fatalf("exitUpstream = %q", opts.exitUpstream)
		}
	})

	t.Run("invalid non-string type rejected", func(t *testing.T) {
		cfgFile := writeTempConfig(t, "bad.json", `{"advertiseRoutes": 12345}`)
		if _, err := parseDaemonOptionsErr([]string{"-config", cfgFile}); err == nil {
			t.Fatal("expected non-string advertiseRoutes to fail")
		}
	})
}

func TestCLIFlagsOverrideConfigValues(t *testing.T) {
	cfgFile := writeTempConfig(t, "override.jsonc", `{
		// Booleans set in both directions to verify false->true and true->false CLI overrides
		"upnp": true,
		"lanDiscovery": false,
		"allowLanAccess": true,
		"insecureHttp": true,
		"advertiseExitNode": true,
		"server": "https://from-config.example.com",
		"mtu": 1400,
		"advertiseRoutes": ["192.168.1.0/24"]
	}`)

	opts, err := parseDaemonOptionsErr([]string{
		"-config", cfgFile,
		"-upnp=false",
		"-lan-discovery=true",
		"-allow-lan-access=false",
		"-insecure-http=false",
		"-advertise-exit-node=false",
		"-server", "https://from-cli.example.com",
		"-mtu", "1360",
		"-advertise-routes", "10.99.0.0/16",
	})
	if err != nil {
		t.Fatalf("parseDaemonOptionsErr: %v", err)
	}
	if opts.enableUPnP {
		t.Fatal("expected CLI -upnp=false to override config upnp:true")
	}
	if !opts.enableLANDis {
		t.Fatal("expected CLI -lan-discovery=true to override config lanDiscovery:false")
	}
	if opts.allowLANAccess || !opts.allowLANAccessSet {
		t.Fatalf("expected CLI -allow-lan-access=false to override config allowLanAccess:true (got %v, set=%v)", opts.allowLANAccess, opts.allowLANAccessSet)
	}
	if opts.allowInsecureHTTP {
		t.Fatal("expected CLI -insecure-http=false to override config insecureHttp:true")
	}
	if opts.advertiseExitNode {
		t.Fatal("expected CLI -advertise-exit-node=false to override config advertiseExitNode:true")
	}
	if opts.serverURL != "https://from-cli.example.com" {
		t.Fatalf("serverURL = %q, want CLI value", opts.serverURL)
	}
	if opts.mtu != 1360 {
		t.Fatalf("mtu = %d, want 1360", opts.mtu)
	}
	wantRoutes := []netip.Prefix{netip.MustParsePrefix("10.99.0.0/16")}
	if !reflect.DeepEqual(opts.parsedAdvertisedRoutes, wantRoutes) {
		t.Fatalf("parsedAdvertisedRoutes = %v, want %v (without exit routes)", opts.parsedAdvertisedRoutes, wantRoutes)
	}
}

func TestAcktierConfigEnvFallback(t *testing.T) {
	envCfg := writeTempConfig(t, "env-config.jsonc", `{
		// Loaded via ACKTIER_CONFIG
		"server": "https://env.example.com",
		"hostname": "env-node",
		"tun": "memory"
	}`)
	cliCfg := writeTempConfig(t, "cli-config.json", `{
		"server": "https://cli-file.example.com",
		"hostname": "cli-file-node"
	}`)

	t.Setenv("ACKTIER_CONFIG", envCfg)

	// 1. No -config flag -> falls back to ACKTIER_CONFIG.
	opts, err := parseDaemonOptionsErr(nil)
	if err != nil {
		t.Fatalf("env fallback failed: %v", err)
	}
	if opts.serverURL != "https://env.example.com" || opts.hostname != "env-node" || opts.tunMode != "memory" {
		t.Fatalf("unexpected env config options: %+v", opts)
	}

	// 2. Explicit -config path overrides ACKTIER_CONFIG.
	opts2, err := parseDaemonOptionsErr([]string{"-config", cliCfg})
	if err != nil {
		t.Fatalf("explicit -config failed: %v", err)
	}
	if opts2.serverURL != "https://cli-file.example.com" || opts2.hostname != "cli-file-node" {
		t.Fatalf("explicit -config did not override ACKTIER_CONFIG: %+v", opts2)
	}

	// 3. Explicit empty -config="" disables ACKTIER_CONFIG fallback.
	opts3, err := parseDaemonOptionsErr([]string{"-config="})
	if err != nil {
		t.Fatalf("explicit empty -config failed: %v", err)
	}
	if opts3.serverURL != "" || opts3.hostname != "" {
		t.Fatalf("expected -config=\"\" to skip ACKTIER_CONFIG, got: %+v", opts3)
	}
}

func TestConfigRejectsUnknownFieldsAndInvalidInputs(t *testing.T) {
	t.Setenv("ACKTIER_CONFIG", "")

	cases := []struct {
		name    string
		content string
		wantErr string
	}{
		{
			name:    "unknown field typo",
			content: `{"server": "https://vpn.example.com", "advertisedRoutes": ["10.0.0.0/8"]}`,
			wantErr: "unknown field",
		},
		{
			name:    "invalid advertiseRoutes CIDR in config",
			content: `{"advertiseRoutes": ["192.168.1.0/24", "not-a-cidr"]}`,
			wantErr: "invalid -advertise-routes CIDR",
		},
		{
			name:    "unterminated block comment",
			content: `{"tun": "memory" /* missing end`,
			wantErr: "unterminated block comment",
		},
		{
			name:    "trailing garbage after object",
			content: `{"tun": "memory"} {"extra": true}`,
			wantErr: "trailing data",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfgFile := writeTempConfig(t, "bad.jsonc", tc.content)
			_, err := parseDaemonOptionsErr([]string{"-config", cfgFile})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantErr, err)
			}
		})
	}

	t.Run("invalid -advertise-routes CLI flag fails fast", func(t *testing.T) {
		_, err := parseDaemonOptionsErr([]string{"-advertise-routes", "10.0.0.0/99"})
		if err == nil || !strings.Contains(err.Error(), "invalid -advertise-routes CIDR") {
			t.Fatalf("expected invalid CIDR error, got: %v", err)
		}
	})

	t.Run("oversized config file rejected", func(t *testing.T) {
		big := `{"hostname":"` + strings.Repeat("a", maxDaemonConfigBytes+10) + `"}`
		cfgFile := writeTempConfig(t, "huge.json", big)
		_, err := parseDaemonOptionsErr([]string{"-config", cfgFile})
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
			t.Fatalf("expected max size error, got: %v", err)
		}
	})
}

func TestAdvertisedRoutesAndAllowLANPreservation(t *testing.T) {
	t.Setenv("ACKTIER_CONFIG", "")

	t.Run("omitted routes and allowLanAccess stay nil in UpOptions to preserve state.json", func(t *testing.T) {
		cfgFile := writeTempConfig(t, "minimal.json", `{"server": "https://vpn.example.com"}`)
		opts, err := parseDaemonOptionsErr([]string{"-config", cfgFile})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		upOpts := opts.buildAutoUpOptions(opts.serverURL, "")
		if upOpts.AdvertisedRoutes != nil {
			t.Fatalf("expected nil AdvertisedRoutes when omitted, got non-nil %v", upOpts.AdvertisedRoutes)
		}
		if upOpts.AllowLANAccess != nil {
			t.Fatalf("expected nil AllowLANAccess when omitted, got %v", *upOpts.AllowLANAccess)
		}
	})

	t.Run("explicit empty array in config produces non-nil empty slice to clear routes", func(t *testing.T) {
		cfgFile := writeTempConfig(t, "clear.json", `{"advertiseRoutes": []}`)
		opts, err := parseDaemonOptionsErr([]string{"-config", cfgFile})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		upOpts := opts.buildAutoUpOptions("https://vpn.example.com", "")
		if upOpts.AdvertisedRoutes == nil || len(upOpts.AdvertisedRoutes) != 0 {
			t.Fatalf("expected non-nil empty AdvertisedRoutes slice, got nil=%v len=%d",
				upOpts.AdvertisedRoutes == nil, len(upOpts.AdvertisedRoutes))
		}
	})

	t.Run("explicit empty CLI -advertise-routes produces non-nil empty slice", func(t *testing.T) {
		opts, err := parseDaemonOptionsErr([]string{"-advertise-routes="})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		upOpts := opts.buildAutoUpOptions("https://vpn.example.com", "")
		if upOpts.AdvertisedRoutes == nil || len(upOpts.AdvertisedRoutes) != 0 {
			t.Fatalf("expected non-nil empty AdvertisedRoutes slice, got nil=%v len=%d",
				upOpts.AdvertisedRoutes == nil, len(upOpts.AdvertisedRoutes))
		}
	})

	t.Run("advertiseExitNode alone sets 0.0.0.0/0 and ::/0", func(t *testing.T) {
		opts, err := parseDaemonOptionsErr([]string{"-advertise-exit-node"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		upOpts := opts.buildAutoUpOptions("https://vpn.example.com", "")
		want := []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
		}
		if !reflect.DeepEqual(upOpts.AdvertisedRoutes, want) {
			t.Fatalf("AdvertisedRoutes = %v, want %v", upOpts.AdvertisedRoutes, want)
		}
	})

	t.Run("explicit allowLanAccess true in config sets non-nil true pointer", func(t *testing.T) {
		cfgFile := writeTempConfig(t, "lan.json", `{"exitNode": "gw-1", "allowLanAccess": true}`)
		opts, err := parseDaemonOptionsErr([]string{"-config", cfgFile})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		upOpts := opts.buildAutoUpOptions("https://vpn.example.com", "")
		if upOpts.AllowLANAccess == nil || !*upOpts.AllowLANAccess {
			t.Fatalf("expected non-nil true AllowLANAccess, got %v", upOpts.AllowLANAccess)
		}
		if upOpts.ExitNode != "gw-1" {
			t.Fatalf("ExitNode = %q, want gw-1", upOpts.ExitNode)
		}
	})
}

func TestDeployExampleClientConfig(t *testing.T) {
	t.Setenv("ACKTIER_CONFIG", "")
	rel := filepath.Join("..", "..", "deploy", "config", "client.example.json")
	opts, err := parseDaemonOptionsErr([]string{"-config", rel})
	if err != nil {
		t.Fatalf("parseDaemonOptionsErr(%s): %v", rel, err)
	}
	if opts.serverURL != "https://vpn.example.com" || opts.tunMode != "os" {
		t.Fatalf("unexpected parsed example client config: server=%q tun=%q", opts.serverURL, opts.tunMode)
	}
}
