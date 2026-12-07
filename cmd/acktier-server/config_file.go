package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

const (
	maxServerConfigBytes = 256 << 10 // 256 KiB
	serverConfigEnvVar   = "ACKTIER_SERVER_CONFIG"
)

// stringOrSlice accepts either a single JSON string (e.g. "loopback,private")
// or a JSON array of strings (e.g. ["loopback", "private"]) and joins trimmed
// non-empty entries with ",".
type stringOrSlice struct {
	value string
	set   bool
}

func joinTrimmedCSV(items []string) string {
	parts := make([]string, 0, len(items))
	for _, item := range items {
		for _, sub := range strings.Split(item, ",") {
			if trimmed := strings.TrimSpace(sub); trimmed != "" {
				parts = append(parts, trimmed)
			}
		}
	}
	return strings.Join(parts, ",")
}

func (s *stringOrSlice) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	switch trimmed[0] {
	case '"':
		var single string
		if err := json.Unmarshal(trimmed, &single); err != nil {
			return err
		}
		s.value = joinTrimmedCSV([]string{single})
		s.set = true
		return nil
	case '[':
		var rawItems []json.RawMessage
		if err := json.Unmarshal(trimmed, &rawItems); err != nil {
			return err
		}
		items := make([]string, 0, len(rawItems))
		for _, rawItem := range rawItems {
			it := bytes.TrimSpace(rawItem)
			if len(it) == 0 || it[0] != '"' {
				return errors.New("expected string or string array")
			}
			var elem string
			if err := json.Unmarshal(it, &elem); err != nil {
				return err
			}
			items = append(items, elem)
		}
		s.value = joinTrimmedCSV(items)
		s.set = true
		return nil
	default:
		return errors.New("expected string or string array")
	}
}

type serverFileConfig struct {
	Listen             *string       `json:"listen"`
	AdminListen        *string       `json:"adminListen"`
	PublicURL          *string       `json:"publicUrl"`
	STUN               *string       `json:"stun"`
	STUNAlt            *string       `json:"stunAlt"`
	STUNPublicHost     *string       `json:"stunPublicHost"`
	STUNAltPublicHost  *string       `json:"stunAltPublicHost"`
	PublicHost         *string       `json:"publicHost"`
	TrustedProxies     stringOrSlice `json:"trustedProxies"`
	DisableRelayData   *bool         `json:"disableRelayData"`
	AllowKeylessJoin   *bool         `json:"allowKeylessJoin"`
	Data               *string       `json:"data"`
	DBDriver           *string       `json:"dbDriver"`
	DBDSN              *string       `json:"dbDsn"`
	MasterKeyFile      *string       `json:"masterKeyFile"`
	BaseDomain         *string       `json:"baseDomain"`
	MultiTenant        *bool         `json:"multiTenant"`
	CenterNode         *bool         `json:"centerNode"`
	AdminPasswordFile  *string       `json:"adminPasswordFile"`
	ResetAdminPassword *bool         `json:"resetAdminPassword"`
	DelegateController *string       `json:"delegateController"`
	TLSCert            *string       `json:"tlsCert"`
	TLSKey             *string       `json:"tlsKey"`
	ACMEHosts          stringOrSlice `json:"acmeHosts"`
	ACMEEmail          *string       `json:"acmeEmail"`
	ACMEHTTP           *string       `json:"acmeHttp"`
	ACMETLSALPN        *string       `json:"acmeTlsAlpn"`
	ACMEProfile        *string       `json:"acmeProfile"`
	ACMEStaging        *bool         `json:"acmeStaging"`
	ACMEDirectory      *string       `json:"acmeDirectory"`
	ACMECacheDir       *string       `json:"acmeCacheDir"`
	InsecureHTTP       *bool         `json:"insecureHttp"`
	CredentialsFile    *string       `json:"credentialsFile"`
	PrintCredentials   *bool         `json:"printCredentials"`
	ManagedOwner       *bool         `json:"managedOwner"`
	ManagedSigner      *string       `json:"managedSigner"`
	CFTunnelToken      *string       `json:"cfTunnelToken"`
	CFQuickTunnel      *bool         `json:"cfQuickTunnel"`
	CFCloudflaredBin   *string       `json:"cfCloudflaredBin"`
	CFAutoDownload     *bool         `json:"cfAutoDownload"`
}

func isJSONSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

// stripJSONC strips UTF-8 BOM, // line comments, /* ... */ block comments, and
// trailing commas before } or ] outside double-quoted JSON strings.
func stripJSONC(src []byte) ([]byte, error) {
	src = bytes.TrimPrefix(src, []byte("\xef\xbb\xbf"))

	noComments := make([]byte, 0, len(src))
	inString := false
	for i := 0; i < len(src); i++ {
		c := src[i]
		if inString {
			noComments = append(noComments, c)
			if c == '\\' {
				if i+1 < len(src) {
					i++
					noComments = append(noComments, src[i])
				}
				continue
			}
			if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			noComments = append(noComments, c)
			continue
		}
		if c == '/' && i+1 < len(src) {
			switch src[i+1] {
			case '/':
				i += 2
				for i < len(src) && src[i] != '\n' {
					i++
				}
				if i < len(src) && src[i] == '\n' {
					noComments = append(noComments, '\n')
				}
				continue
			case '*':
				i += 2
				closed := false
				noComments = append(noComments, ' ')
				for i < len(src) {
					if src[i] == '*' && i+1 < len(src) && src[i+1] == '/' {
						i++
						closed = true
						break
					}
					if src[i] == '\n' {
						noComments = append(noComments, '\n')
					}
					i++
				}
				if !closed {
					return nil, errors.New("unterminated block comment")
				}
				continue
			}
		}
		noComments = append(noComments, c)
	}

	out := make([]byte, 0, len(noComments))
	inString = false
	var prevNonWS byte
	for i := 0; i < len(noComments); i++ {
		c := noComments[i]
		if inString {
			out = append(out, c)
			if c == '\\' {
				if i+1 < len(noComments) {
					i++
					out = append(out, noComments[i])
				}
				continue
			}
			if c == '"' {
				inString = false
				prevNonWS = '"'
			}
			continue
		}
		if c == '"' {
			inString = true
			out = append(out, c)
			continue
		}
		if c == ',' && prevNonWS != 0 && prevNonWS != '{' && prevNonWS != '[' && prevNonWS != ',' && prevNonWS != ':' {
			j := i + 1
			for j < len(noComments) && isJSONSpace(noComments[j]) {
				j++
			}
			if j < len(noComments) && (noComments[j] == '}' || noComments[j] == ']') {
				continue
			}
		}
		out = append(out, c)
		if !isJSONSpace(c) {
			prevNonWS = c
		}
	}
	return out, nil
}

func readServerConfigFile(path string) (serverFileConfig, error) {
	f, err := os.Open(path)
	if err != nil {
		return serverFileConfig{}, fmt.Errorf("open server config %s: %w", path, err)
	}
	defer f.Close()

	if info, err := f.Stat(); err == nil {
		if info.IsDir() {
			return serverFileConfig{}, fmt.Errorf("server config %s is a directory", path)
		}
		if info.Mode().IsRegular() && info.Size() > maxServerConfigBytes {
			return serverFileConfig{}, fmt.Errorf("server config %s exceeds maximum size of %d bytes", path, maxServerConfigBytes)
		}
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxServerConfigBytes+1))
	if err != nil {
		return serverFileConfig{}, fmt.Errorf("read server config %s: %w", path, err)
	}
	if len(raw) > maxServerConfigBytes {
		return serverFileConfig{}, fmt.Errorf("server config %s exceeds maximum size of %d bytes", path, maxServerConfigBytes)
	}

	cleaned, err := stripJSONC(raw)
	if err != nil {
		return serverFileConfig{}, fmt.Errorf("parse server config %s: %w", path, err)
	}
	trimmed := bytes.TrimSpace(cleaned)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return serverFileConfig{}, fmt.Errorf("parse server config %s: top-level JSON value must be an object", path)
	}

	var cfg serverFileConfig
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return serverFileConfig{}, fmt.Errorf("parse server config %s: %w", path, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return serverFileConfig{}, fmt.Errorf("parse server config %s: unexpected trailing JSON content", path)
		}
		return serverFileConfig{}, fmt.Errorf("parse server config %s: %w", path, err)
	}
	return cfg, nil
}

func resolveServerConfigPath(configFlagVal string, cliSet map[string]bool) string {
	if p := strings.TrimSpace(configFlagVal); p != "" {
		return p
	}
	if cliSet["config"] {
		return ""
	}
	return strings.TrimSpace(os.Getenv(serverConfigEnvVar))
}

func applyServerConfigFlagSet(fs *flag.FlagSet, configFlagVal string) (map[string]bool, error) {
	cliSet := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		cliSet[f.Name] = true
	})
	effectiveSet := make(map[string]bool, len(cliSet)+16)
	for name := range cliSet {
		effectiveSet[name] = true
	}

	cfgPath := resolveServerConfigPath(configFlagVal, cliSet)
	if cfgPath == "" {
		return effectiveSet, nil
	}
	cfg, err := readServerConfigFile(cfgPath)
	if err != nil {
		return nil, err
	}

	setFlag := func(name, val string) error {
		if fs.Lookup(name) == nil || cliSet[name] {
			return nil
		}
		if err := fs.Set(name, val); err != nil {
			return fmt.Errorf("apply server config flag -%s: %w", name, err)
		}
		effectiveSet[name] = true
		return nil
	}
	setStr := func(name string, v *string) error {
		if v == nil {
			return nil
		}
		return setFlag(name, *v)
	}
	setBool := func(name string, v *bool) error {
		if v == nil {
			return nil
		}
		return setFlag(name, strconv.FormatBool(*v))
	}
	setCSV := func(name string, v stringOrSlice) error {
		if !v.set {
			return nil
		}
		return setFlag(name, v.value)
	}

	applySteps := []func() error{
		func() error { return setStr("listen", cfg.Listen) },
		func() error { return setStr("admin-listen", cfg.AdminListen) },
		func() error { return setStr("public-url", cfg.PublicURL) },
		func() error { return setStr("stun", cfg.STUN) },
		func() error { return setStr("stun-alt", cfg.STUNAlt) },
		func() error { return setStr("stun-public-host", cfg.STUNPublicHost) },
		func() error { return setStr("stun-alt-public-host", cfg.STUNAltPublicHost) },
		func() error { return setStr("public-host", cfg.PublicHost) },
		func() error { return setCSV("trusted-proxies", cfg.TrustedProxies) },
		func() error { return setBool("disable-relay-data", cfg.DisableRelayData) },
		func() error { return setBool("allow-keyless-join", cfg.AllowKeylessJoin) },
		func() error { return setStr("data", cfg.Data) },
		func() error { return setStr("db-driver", cfg.DBDriver) },
		func() error { return setStr("db-dsn", cfg.DBDSN) },
		func() error { return setStr("master-key-file", cfg.MasterKeyFile) },
		func() error { return setStr("base-domain", cfg.BaseDomain) },
		func() error { return setBool("multi-tenant", cfg.MultiTenant) },
		func() error { return setBool("center-node", cfg.CenterNode) },
		func() error { return setStr("admin-password-file", cfg.AdminPasswordFile) },
		func() error { return setBool("reset-admin-password", cfg.ResetAdminPassword) },
		func() error { return setStr("delegate-controller", cfg.DelegateController) },
		func() error { return setStr("tls-cert", cfg.TLSCert) },
		func() error { return setStr("tls-key", cfg.TLSKey) },
		func() error { return setCSV("acme-hosts", cfg.ACMEHosts) },
		func() error { return setStr("acme-email", cfg.ACMEEmail) },
		func() error { return setStr("acme-http", cfg.ACMEHTTP) },
		func() error { return setStr("acme-tls-alpn", cfg.ACMETLSALPN) },
		func() error { return setStr("acme-profile", cfg.ACMEProfile) },
		func() error { return setBool("acme-staging", cfg.ACMEStaging) },
		func() error { return setStr("acme-directory", cfg.ACMEDirectory) },
		func() error { return setStr("acme-cache-dir", cfg.ACMECacheDir) },
		func() error { return setBool("insecure-http", cfg.InsecureHTTP) },
		func() error { return setStr("credentials-file", cfg.CredentialsFile) },
		func() error { return setBool("print-credentials", cfg.PrintCredentials) },
		func() error { return setBool("managed-owner", cfg.ManagedOwner) },
		func() error { return setStr("managed-signer", cfg.ManagedSigner) },
		func() error { return setStr("cf-tunnel-token", cfg.CFTunnelToken) },
		func() error { return setBool("cf-quick-tunnel", cfg.CFQuickTunnel) },
		func() error { return setStr("cf-cloudflared-bin", cfg.CFCloudflaredBin) },
		func() error { return setBool("cf-auto-download", cfg.CFAutoDownload) },
	}
	for _, step := range applySteps {
		if err := step(); err != nil {
			return nil, err
		}
	}
	return effectiveSet, nil
}
