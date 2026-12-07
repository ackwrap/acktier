package main

import (
	"flag"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/ackwrap/acktier/internal/server/store"
)

func newTestServerFlagSet() *flag.FlagSet {
	fs := flag.NewFlagSet("acktier-server", flag.ContinueOnError)
	fs.String("config", "", "")
	fs.String("listen", "127.0.0.1:8080", "")
	fs.String("admin-listen", defaultAdminListenAddr, "")
	fs.String("public-url", "", "")
	fs.String("stun", "0.0.0.0:3478", "")
	fs.String("stun-alt", "0.0.0.0:3479", "")
	fs.String("stun-public-host", "", "")
	fs.String("stun-alt-public-host", "", "")
	fs.String("public-host", "127.0.0.1", "")
	fs.String("trusted-proxies", "", "")
	fs.Bool("disable-relay-data", false, "")
	fs.Bool("allow-keyless-join", true, "")
	fs.String("data", defaultCenterDB, "")
	fs.String("db-driver", "auto", "")
	fs.String("db-dsn", "", "")
	fs.String("master-key-file", "", "")
	fs.String("base-domain", "", "")
	fs.Bool("multi-tenant", false, "")
	fs.Bool("center-node", true, "")
	fs.String("admin-password-file", "", "")
	fs.Bool("reset-admin-password", false, "")
	fs.String("delegate-controller", "", "")
	fs.String("tls-cert", "", "")
	fs.String("tls-key", "", "")
	fs.String("acme-hosts", "", "")
	fs.String("acme-email", "", "")
	fs.String("acme-http", "", "")
	fs.String("acme-tls-alpn", "", "")
	fs.String("acme-profile", "", "")
	fs.Bool("acme-staging", false, "")
	fs.String("acme-directory", "", "")
	fs.String("acme-cache-dir", "", "")
	fs.Bool("insecure-http", false, "")
	fs.String("credentials-file", "", "")
	fs.Bool("print-credentials", false, "")
	fs.Bool("managed-owner", false, "")
	fs.String("managed-signer", "", "")
	fs.String("cf-tunnel-token", "", "")
	fs.Bool("cf-quick-tunnel", false, "")
	fs.String("cf-cloudflared-bin", "", "")
	fs.Bool("cf-auto-download", true, "")
	return fs
}

func newTestResetPasswordFlagSet() *flag.FlagSet {
	fs := flag.NewFlagSet("reset-password", flag.ContinueOnError)
	fs.String("config", "", "")
	fs.String("data", defaultCenterDB, "")
	fs.String("db-driver", "auto", "")
	fs.String("db-dsn", "", "")
	fs.String("username", "admin", "")
	fs.String("admin-password-file", "", "")
	fs.String("credentials-file", "", "")
	return fs
}

func writeTempConfig(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "server.jsonc")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}
	return p
}

func TestServerConfigJSONCPreservesQuotedURLsAndStripsComments(t *testing.T) {
	t.Setenv(serverConfigEnvVar, "")
	cfgPath := writeTempConfig(t, "\xef\xbb\xbf"+`{
		// Single-line comment before URL containing //
		"publicUrl": "https://vpn.example.com", // inline comment
		/* Multi-line block comment
		   with // and /* nested markers and trailing comma notes */
		"dbDsn": "postgres://user:p//w@host/db?sslmode=require",
		"adminPasswordFile": "C:\\secrets\\pw/*not-comment*/.txt",
		"trustedProxies": [
			"loopback",
			"private", // trailing comma in array followed by comment
		],
		"acmeHosts": [
			"vpn.example.com",
			"203.0.113.10",
		], // trailing comma in object followed by comment
	}`)

	fs := newTestServerFlagSet()
	if err := fs.Parse([]string{"-config", cfgPath}); err != nil {
		t.Fatalf("parse flags: %v", err)
	}
	eff, err := applyServerConfigFlagSet(fs, fs.Lookup("config").Value.String())
	if err != nil {
		t.Fatalf("applyServerConfigFlagSet: %v", err)
	}

	checks := map[string]string{
		"public-url":          "https://vpn.example.com",
		"db-dsn":              "postgres://user:p//w@host/db?sslmode=require",
		"admin-password-file": `C:\secrets\pw/*not-comment*/.txt`,
		"trusted-proxies":     "loopback,private",
		"acme-hosts":          "vpn.example.com,203.0.113.10",
	}
	for name, want := range checks {
		if got := fs.Lookup(name).Value.String(); got != want {
			t.Errorf("flag -%s = %q, want %q", name, got, want)
		}
		if !eff[name] {
			t.Errorf("effectiveSet[%q] = false, want true", name)
		}
	}
}

func TestStringOrSliceFormsAndExplicitEmpty(t *testing.T) {
	t.Setenv(serverConfigEnvVar, "")

	t.Run("string_form", func(t *testing.T) {
		cfgPath := writeTempConfig(t, `{
			"trustedProxies": " loopback , 10.0.0.0/8 , ",
			"acmeHosts": "vpn.example.com,203.0.113.5"
		}`)
		fs := newTestServerFlagSet()
		_ = fs.Parse([]string{"-config", cfgPath})
		eff, err := applyServerConfigFlagSet(fs, cfgPath)
		if err != nil {
			t.Fatalf("applyServerConfigFlagSet: %v", err)
		}
		if got := fs.Lookup("trusted-proxies").Value.String(); got != "loopback,10.0.0.0/8" {
			t.Fatalf("trusted-proxies = %q, want loopback,10.0.0.0/8", got)
		}
		if got := fs.Lookup("acme-hosts").Value.String(); got != "vpn.example.com,203.0.113.5" {
			t.Fatalf("acme-hosts = %q, want vpn.example.com,203.0.113.5", got)
		}
		if !eff["trusted-proxies"] || !eff["acme-hosts"] {
			t.Fatalf("expected effectiveSet for trusted-proxies and acme-hosts: %+v", eff)
		}
	})

	t.Run("explicit_empty_vs_omitted", func(t *testing.T) {
		cfgPath := writeTempConfig(t, `{
			"trustedProxies": []
		}`)
		fs := newTestServerFlagSet()
		_ = fs.Parse([]string{"-config", cfgPath})
		eff, err := applyServerConfigFlagSet(fs, cfgPath)
		if err != nil {
			t.Fatalf("applyServerConfigFlagSet: %v", err)
		}
		if !eff["trusted-proxies"] {
			t.Fatal("expected explicit empty array trustedProxies to mark effectiveSet")
		}
		if eff["acme-hosts"] {
			t.Fatal("omitted acmeHosts must not mark effectiveSet")
		}
	})

	t.Run("reject_non_string_elements", func(t *testing.T) {
		for _, bad := range []string{
			`{"trustedProxies": 123}`,
			`{"acmeHosts": ["vpn.example.com", 443]}`,
			`{"acmeHosts": [null]}`,
		} {
			cfgPath := writeTempConfig(t, bad)
			fs := newTestServerFlagSet()
			_ = fs.Parse([]string{"-config", cfgPath})
			if _, err := applyServerConfigFlagSet(fs, cfgPath); err == nil {
				t.Fatalf("expected error for invalid stringOrSlice payload %s", bad)
			}
		}
	})
}

func TestAllServerConfigFieldsMapToRunServerFlags(t *testing.T) {
	t.Setenv(serverConfigEnvVar, "")

	// Verify via AST that newTestServerFlagSet matches every flag defined in runServer().
	fset := token.NewFileSet()
	fileAST, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatalf("parse main.go: %v", err)
	}
	runServerFlags := make(map[string]bool)
	for _, decl := range fileAST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "runServer" {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) < 1 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkgIdent, ok := sel.X.(*ast.Ident)
			if !ok || pkgIdent.Name != "flag" || (sel.Sel.Name != "String" && sel.Sel.Name != "Bool") {
				return true
			}
			lit, ok := call.Args[0].(*ast.BasicLit)
			if ok && lit.Kind == token.STRING {
				if name, err := strconv.Unquote(lit.Value); err == nil {
					runServerFlags[name] = true
				}
			}
			return true
		})
	}
	if len(runServerFlags) == 0 {
		t.Fatal("failed to discover runServer flags from main.go")
	}

	cfgPath := writeTempConfig(t, `{
		"listen": "0.0.0.0:8443",
		"adminListen": "same",
		"publicUrl": "https://vpn.example.com:8443",
		"stun": "127.0.0.1:13478",
		"stunAlt": "127.0.0.1:13479",
		"stunPublicHost": "198.51.100.1",
		"stunAltPublicHost": "198.51.100.2",
		"publicHost": "198.51.100.3",
		"trustedProxies": ["loopback", "10.0.0.0/8"],
		"disableRelayData": true,
		"allowKeylessJoin": false,
		"data": "/var/lib/acktier/server.sqlite",
		"dbDriver": "postgres",
		"dbDsn": "postgres://ack:pw@127.0.0.1:5432/acktier",
		"masterKeyFile": "/etc/acktier/master.key",
		"baseDomain": "mesh.example.com",
		"multiTenant": true,
		"centerNode": false,
		"adminPasswordFile": "/etc/acktier/admin.pw",
		"resetAdminPassword": true,
		"delegateController": "/etc/acktier/controller-trust.json",
		"tlsCert": "/etc/acktier/server.crt",
		"tlsKey": "/etc/acktier/server.key",
		"acmeHosts": ["vpn.example.com"],
		"acmeEmail": "ops@example.com",
		"acmeHttp": ":80",
		"acmeTlsAlpn": ":443",
		"acmeProfile": "shortlived",
		"acmeStaging": true,
		"acmeDirectory": "https://acme-staging-v02.api.letsencrypt.org/directory",
		"acmeCacheDir": "/var/lib/acktier/acme",
		"insecureHttp": true,
		"credentialsFile": "/etc/acktier/creds.json",
		"printCredentials": true,
		"managedOwner": true,
		"managedSigner": "/etc/acktier/managed-signer.json",
		"cfTunnelToken": "cf_tok_123",
		"cfQuickTunnel": true,
		"cfCloudflaredBin": "/usr/local/bin/cloudflared",
		"cfAutoDownload": false
	}`)

	fs := newTestServerFlagSet()
	if err := fs.Parse([]string{"-config", cfgPath}); err != nil {
		t.Fatalf("parse flags: %v", err)
	}
	eff, err := applyServerConfigFlagSet(fs, cfgPath)
	if err != nil {
		t.Fatalf("applyServerConfigFlagSet: %v", err)
	}

	for flagName := range runServerFlags {
		if fs.Lookup(flagName) == nil {
			t.Errorf("runServer flag -%s missing from test server FlagSet", flagName)
		}
		if !eff[flagName] {
			t.Errorf("runServer flag -%s was not populated by full serverFileConfig", flagName)
		}
	}
}

func TestCLIOverridesConfigAndTracksEffectiveSet(t *testing.T) {
	t.Setenv(serverConfigEnvVar, "")
	cfgPath := writeTempConfig(t, `{
		"listen": "0.0.0.0:8443",
		"centerNode": false,
		"publicHost": "203.0.113.10",
		"masterKeyFile": "/cfg/master.key",
		"cfTunnelToken": "cfg-token",
		"trustedProxies": ["private"]
	}`)

	// Case 1: Config values take effect and populate effectiveSet when CLI flags are omitted.
	fs1 := newTestServerFlagSet()
	if err := fs1.Parse([]string{"-config", cfgPath}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	eff1, err := applyServerConfigFlagSet(fs1, fs1.Lookup("config").Value.String())
	if err != nil {
		t.Fatalf("applyServerConfigFlagSet: %v", err)
	}
	for _, key := range []string{"center-node", "public-host", "master-key-file", "cf-tunnel-token", "listen", "trusted-proxies"} {
		if !eff1[key] {
			t.Errorf("effectiveSet[%q] = false, want true", key)
		}
	}
	if got := fs1.Lookup("center-node").Value.String(); got != "false" {
		t.Fatalf("center-node from config = %q, want false", got)
	}
	if got := fs1.Lookup("cf-tunnel-token").Value.String(); got != "cfg-token" {
		t.Fatalf("cf-tunnel-token from config = %q, want cfg-token", got)
	}

	// Case 2: Explicit CLI flags override server.json values, including -center-node=true overriding false.
	fs2 := newTestServerFlagSet()
	if err := fs2.Parse([]string{
		"-config", cfgPath,
		"-listen", "127.0.0.1:9090",
		"-center-node=true",
		"-cf-tunnel-token", "cli-token",
		"-trusted-proxies", "loopback",
	}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	eff2, err := applyServerConfigFlagSet(fs2, fs2.Lookup("config").Value.String())
	if err != nil {
		t.Fatalf("applyServerConfigFlagSet: %v", err)
	}
	if got := fs2.Lookup("listen").Value.String(); got != "127.0.0.1:9090" {
		t.Fatalf("CLI -listen failed to override config: got %q", got)
	}
	if got := fs2.Lookup("center-node").Value.String(); got != "true" {
		t.Fatalf("CLI -center-node=true failed to override config false: got %q", got)
	}
	if got := fs2.Lookup("cf-tunnel-token").Value.String(); got != "cli-token" {
		t.Fatalf("CLI -cf-tunnel-token failed to override config: got %q", got)
	}
	if got := fs2.Lookup("trusted-proxies").Value.String(); got != "loopback" {
		t.Fatalf("CLI -trusted-proxies failed to override config: got %q", got)
	}
	if got := fs2.Lookup("public-host").Value.String(); got != "203.0.113.10" {
		t.Fatalf("non-overridden public-host = %q, want 203.0.113.10", got)
	}
	for _, key := range []string{"center-node", "public-host", "master-key-file", "cf-tunnel-token"} {
		if !eff2[key] {
			t.Errorf("effectiveSet[%q] = false, want true", key)
		}
	}
}

func TestResetPasswordFlagSetAppliesSharedServerConfigAndRejectsUnknownKeys(t *testing.T) {
	t.Setenv(serverConfigEnvVar, "")

	cfgPath := writeTempConfig(t, `{
		// Shared server.json with listener & proxy settings alongside storage paths
		"listen": "0.0.0.0:8443",
		"publicUrl": "https://vpn.example.com",
		"trustedProxies": ["loopback", "private"],
		"centerNode": false,
		"data": "/srv/acktier/center.sqlite",
		"dbDriver": "sqlite",
		"dbDsn": "",
		"adminPasswordFile": "/srv/acktier/admin.pw",
		"credentialsFile": "/srv/acktier/creds.json",
	}`)

	fs := newTestResetPasswordFlagSet()
	if err := fs.Parse([]string{"-config", cfgPath, "-credentials-file", "/cli/creds.json"}); err != nil {
		t.Fatalf("parse reset-password flags: %v", err)
	}
	eff, err := applyServerConfigFlagSet(fs, fs.Lookup("config").Value.String())
	if err != nil {
		t.Fatalf("applyServerConfigFlagSet on reset-password FlagSet failed: %v", err)
	}
	if got := fs.Lookup("data").Value.String(); got != "/srv/acktier/center.sqlite" {
		t.Fatalf("data = %q, want /srv/acktier/center.sqlite", got)
	}
	if got := fs.Lookup("admin-password-file").Value.String(); got != "/srv/acktier/admin.pw" {
		t.Fatalf("admin-password-file = %q, want /srv/acktier/admin.pw", got)
	}
	if got := fs.Lookup("credentials-file").Value.String(); got != "/cli/creds.json" {
		t.Fatalf("CLI -credentials-file should override config, got %q", got)
	}
	if eff["listen"] || eff["public-url"] {
		t.Fatalf("effectiveSet on reset-password should not include unmapped server flags: %+v", eff)
	}

	// Genuinely unknown field must still be rejected even in reset-password mode.
	badCfgPath := writeTempConfig(t, `{
		"data": "/srv/acktier/center.sqlite",
		"typoField": 123
	}`)
	badFS := newTestResetPasswordFlagSet()
	_ = badFS.Parse([]string{"-config", badCfgPath})
	if _, err := applyServerConfigFlagSet(badFS, badCfgPath); err == nil || !strings.Contains(err.Error(), "typoField") {
		t.Fatalf("expected unknown field error mentioning typoField, got: %v", err)
	}
}

func TestResetPasswordCLISubprocessWithConfigFile(t *testing.T) {
	if len(os.Args) > 2 && os.Args[2] == "--" {
		runResetPasswordCLI(os.Args[3:])
		return
	}
	t.Setenv("ACKTIER_ADMIN_PASSWORD", "")
	t.Setenv(serverConfigEnvVar, "")

	dir := t.TempDir()
	statePath := filepath.Join(dir, "center", "server.sqlite")
	st, err := store.NewFileStore(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := provisionAdminPassword(st, "", false, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	pwFile := filepath.Join(dir, "new-admin.pw")
	const wantPw = "reset-from-jsonc-config-pw"
	if err := os.WriteFile(pwFile, []byte(wantPw+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	credsPath := filepath.Join(dir, "creds.json")
	cfgBytes := `{
		// Full server config reused for reset-password
		"listen": "0.0.0.0:443",
		"publicUrl": "https://vpn.example.com",
		"data": ` + strconv.Quote(statePath) + `,
		"adminPasswordFile": ` + strconv.Quote(pwFile) + `,
		"credentialsFile": ` + strconv.Quote(credsPath) + `,
	}`
	cfgPath := filepath.Join(dir, "server.jsonc")
	if err := os.WriteFile(cfgPath, []byte(cfgBytes), 0o600); err != nil {
		t.Fatal(err)
	}

	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), bin, "-test.run=^TestResetPasswordCLISubprocessWithConfigFile$", "--", "-config", cfgPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("runResetPasswordCLI with -config failed: %v\n%s", err, out)
	}

	reopened, err := store.NewFileStore(statePath)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if !reopened.VerifyAdminPassword(wantPw) {
		t.Fatal("reset-password with -config did not apply new password to configured SQLite store")
	}
}

func TestEnvFallbackAndValidationLimits(t *testing.T) {
	envCfgPath := writeTempConfig(t, `{
		"listen": "127.0.0.1:18080",
		"managedOwner": true
	}`)
	cliCfgPath := writeTempConfig(t, `{
		"listen": "127.0.0.1:28080"
	}`)

	t.Run("env_fallback_used_when_flag_omitted", func(t *testing.T) {
		t.Setenv(serverConfigEnvVar, envCfgPath)
		fs := newTestServerFlagSet()
		if err := fs.Parse(nil); err != nil {
			t.Fatal(err)
		}
		eff, err := applyServerConfigFlagSet(fs, fs.Lookup("config").Value.String())
		if err != nil {
			t.Fatalf("applyServerConfigFlagSet: %v", err)
		}
		if got := fs.Lookup("listen").Value.String(); got != "127.0.0.1:18080" {
			t.Fatalf("listen = %q, want 127.0.0.1:18080", got)
		}
		if !eff["managed-owner"] || fs.Lookup("managed-owner").Value.String() != "true" {
			t.Fatalf("managed-owner not applied from %s", serverConfigEnvVar)
		}
	})

	t.Run("cli_config_overrides_env", func(t *testing.T) {
		t.Setenv(serverConfigEnvVar, envCfgPath)
		fs := newTestServerFlagSet()
		if err := fs.Parse([]string{"-config", cliCfgPath}); err != nil {
			t.Fatal(err)
		}
		eff, err := applyServerConfigFlagSet(fs, fs.Lookup("config").Value.String())
		if err != nil {
			t.Fatalf("applyServerConfigFlagSet: %v", err)
		}
		if got := fs.Lookup("listen").Value.String(); got != "127.0.0.1:28080" {
			t.Fatalf("listen = %q, want 127.0.0.1:28080", got)
		}
		if eff["managed-owner"] {
			t.Fatal("env config should not have been loaded when -config was passed")
		}
	})

	t.Run("explicit_empty_cli_config_disables_env", func(t *testing.T) {
		t.Setenv(serverConfigEnvVar, envCfgPath)
		fs := newTestServerFlagSet()
		if err := fs.Parse([]string{"-config="}); err != nil {
			t.Fatal(err)
		}
		eff, err := applyServerConfigFlagSet(fs, fs.Lookup("config").Value.String())
		if err != nil {
			t.Fatalf("applyServerConfigFlagSet: %v", err)
		}
		if got := fs.Lookup("listen").Value.String(); got != "127.0.0.1:8080" {
			t.Fatalf("listen = %q, want default 127.0.0.1:8080", got)
		}
		if eff["listen"] || eff["managed-owner"] {
			t.Fatalf("expected env config skipped when -config= passed explicitly: %+v", eff)
		}
	})

	t.Run("reject_oversized_and_malformed_jsonc", func(t *testing.T) {
		t.Setenv(serverConfigEnvVar, "")
		oversized := `{"listen":"127.0.0.1:8080"}` + strings.Repeat(" ", maxServerConfigBytes)
		bigPath := writeTempConfig(t, oversized)
		fs := newTestServerFlagSet()
		_ = fs.Parse([]string{"-config", bigPath})
		if _, err := applyServerConfigFlagSet(fs, bigPath); err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
			t.Fatalf("expected size limit error, got: %v", err)
		}

		for _, malformed := range []string{
			`{"listen": "127.0.0.1:8080" /* unterminated`,
			`{"trustedProxies": ["loopback",,]}`,
			`{,}`,
			`["not-an-object"]`,
			`{"listen": "127.0.0.1:8080"} {"extra": true}`,
		} {
			p := writeTempConfig(t, malformed)
			mfs := newTestServerFlagSet()
			_ = mfs.Parse([]string{"-config", p})
			if _, err := applyServerConfigFlagSet(mfs, p); err == nil {
				t.Fatalf("expected error for malformed config: %s", malformed)
			}
		}
	})
}

func TestDeployExampleServerConfigs(t *testing.T) {
	t.Setenv(serverConfigEnvVar, "")
	for _, rel := range []string{
		filepath.Join("..", "..", "deploy", "config", "server.example.json"),
		filepath.Join("..", "..", "deploy", "config", "server-acme-ip.example.json"),
	} {
		t.Run(filepath.Base(rel), func(t *testing.T) {
			fs := newTestServerFlagSet()
			if err := fs.Parse([]string{"-config", rel}); err != nil {
				t.Fatalf("parse -config %s: %v", rel, err)
			}
			eff, err := applyServerConfigFlagSet(fs, rel)
			if err != nil {
				t.Fatalf("applyServerConfigFlagSet(%s): %v", rel, err)
			}
			if !eff["listen"] || !eff["data"] || !eff["center-node"] {
				t.Fatalf("expected core keys applied from %s, got %+v", rel, eff)
			}
		})
	}
}
