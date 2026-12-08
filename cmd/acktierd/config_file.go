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

const maxDaemonConfigBytes = 256 << 10

// stringOrSlice unmarshals either a comma-separated JSON string or a JSON array
// of strings, tracking whether a non-null value was explicitly provided.
type stringOrSlice struct {
	value string
	set   bool
}

func (s *stringOrSlice) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	switch trimmed[0] {
	case '"':
		var raw string
		if err := json.Unmarshal(trimmed, &raw); err != nil {
			return err
		}
		s.value = joinTrimmedCSV(strings.Split(raw, ","))
		s.set = true
		return nil
	case '[':
		var raw []*string
		if err := json.Unmarshal(trimmed, &raw); err != nil {
			return err
		}
		parts := make([]string, 0, len(raw))
		for _, item := range raw {
			if item == nil {
				return errors.New("array elements must be strings, got null")
			}
			for _, sub := range strings.Split(*item, ",") {
				if v := strings.TrimSpace(sub); v != "" {
					parts = append(parts, v)
				}
			}
		}
		s.value = strings.Join(parts, ",")
		s.set = true
		return nil
	default:
		return fmt.Errorf("expected string or array of strings, got %s", string(trimmed))
	}
}

func joinTrimmedCSV(items []string) string {
	parts := make([]string, 0, len(items))
	for _, item := range items {
		if v := strings.TrimSpace(item); v != "" {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, ",")
}

type daemonConfigFile struct {
	State             *string       `json:"state"`
	RequireJoined     *bool         `json:"requireJoined"`
	IPC               *string       `json:"ipc"`
	API               *string       `json:"api"`
	InsecureRemoteAPI *bool         `json:"insecureRemoteApi"`
	UDP               *string       `json:"udp"`
	TCP               *string       `json:"tcp"`
	HY2               *string       `json:"hy2"`
	AnyTLS            *string       `json:"anytls"`
	UPnP              *bool         `json:"upnp"`
	LANDiscovery      *bool         `json:"lanDiscovery"`
	PublicSTUN        *bool         `json:"publicStun"`
	STUNServers       stringOrSlice `json:"stunServers"`
	TUN               *string       `json:"tun"`
	IfName            *string       `json:"ifname"`
	MTU               *int          `json:"mtu"`
	ExitForwarding    *string       `json:"exitForwarding"`
	ExitUpstream      stringOrSlice `json:"exitUpstream"`
	Sub2Proxy         *string       `json:"sub2proxy"`
	ExitUpstreamMode  *string       `json:"exitUpstreamMode"`
	ExitUpstreamDNS   stringOrSlice `json:"exitUpstreamDns"`
	RelayMode         *string       `json:"relayMode"`
	RelayMaxMbps      *float64      `json:"relayMaxMbps"`
	CanRelay          *bool         `json:"canRelay"`
	Server            *string       `json:"server"`
	AuthKey           *string       `json:"authKey"`
	Hostname          *string       `json:"hostname"`
	AdvertiseRoutes   stringOrSlice `json:"advertiseRoutes"`
	AdvertiseExitNode *bool         `json:"advertiseExitNode"`
	ExitNode          *string       `json:"exitNode"`
	AllowLANAccess    *bool         `json:"allowLanAccess"`
	ExitBypass        stringOrSlice `json:"exitBypass"`
	ExitBypassDomains stringOrSlice `json:"exitBypassDomains"`
	ExitBypassCN      *bool         `json:"exitBypassCn"`
	ExitBypassDNS     stringOrSlice `json:"exitBypassDns"`
	TLSCA             *string       `json:"tlsCa"`
	InsecureHTTP      *bool         `json:"insecureHttp"`
	ControlLeaseTTL   *string       `json:"controlLeaseTtl"`
	TrustedDir        *string       `json:"trustedDir"`
	SavedListeners    *bool         `json:"savedListeners"`
	LiveListeners     *bool         `json:"liveListeners"`
}

// stripJSONC removes // line comments, /* ... */ block comments, and trailing
// commas before } or ] outside double-quoted JSON strings while preserving line numbers.
func stripJSONC(src []byte) ([]byte, error) {
	src = bytes.TrimPrefix(src, []byte{0xEF, 0xBB, 0xBF})
	noComments := make([]byte, 0, len(src))
	inString := false
	for i := 0; i < len(src); {
		c := src[i]
		if inString {
			noComments = append(noComments, c)
			if c == '\\' && i+1 < len(src) {
				noComments = append(noComments, src[i+1])
				i += 2
				continue
			}
			if c == '"' {
				inString = false
			}
			i++
			continue
		}
		if c == '"' {
			inString = true
			noComments = append(noComments, c)
			i++
			continue
		}
		if c == '/' && i+1 < len(src) && src[i+1] == '/' {
			i += 2
			for i < len(src) && src[i] != '\n' && src[i] != '\r' {
				i++
			}
			continue
		}
		if c == '/' && i+1 < len(src) && src[i+1] == '*' {
			i += 2
			closed := false
			for i < len(src) {
				if src[i] == '*' && i+1 < len(src) && src[i+1] == '/' {
					noComments = append(noComments, ' ')
					i += 2
					closed = true
					break
				}
				if src[i] == '\n' || src[i] == '\r' {
					noComments = append(noComments, src[i])
				}
				i++
			}
			if !closed {
				return nil, errors.New("unterminated block comment in JSONC config")
			}
			continue
		}
		noComments = append(noComments, c)
		i++
	}

	out := make([]byte, 0, len(noComments))
	inString = false
	for i := 0; i < len(noComments); {
		c := noComments[i]
		if inString {
			out = append(out, c)
			if c == '\\' && i+1 < len(noComments) {
				out = append(out, noComments[i+1])
				i += 2
				continue
			}
			if c == '"' {
				inString = false
			}
			i++
			continue
		}
		if c == '"' {
			inString = true
			out = append(out, c)
			i++
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(noComments) && isJSONSpace(noComments[j]) {
				j++
			}
			if j < len(noComments) && (noComments[j] == '}' || noComments[j] == ']') {
				out = append(out, ' ')
				i++
				continue
			}
		}
		out = append(out, c)
		i++
	}
	return out, nil
}

func isJSONSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n'
}

func decodeDaemonConfig(data []byte) (*daemonConfigFile, error) {
	if len(data) > maxDaemonConfigBytes {
		return nil, fmt.Errorf("config file exceeds maximum size of %d bytes", maxDaemonConfigBytes)
	}
	cleaned, err := stripJSONC(data)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(cleaned)
	if len(trimmed) == 0 {
		return nil, errors.New("config file is empty")
	}
	if trimmed[0] != '{' {
		return nil, errors.New("config file root must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var cfg daemonConfigFile
	if err := dec.Decode(&cfg); err != nil {
		return nil, err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("unexpected trailing data after JSON config object")
	}
	return &cfg, nil
}

func loadDaemonConfigFile(path string, fs *flag.FlagSet, cliSet map[string]bool) (map[string]bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open config %s: %w", path, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxDaemonConfigBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	cfg, err := decodeDaemonConfig(data)
	if err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	cfgSet, err := applyDaemonConfig(cfg, fs, cliSet)
	if err != nil {
		return nil, fmt.Errorf("apply config %s: %w", path, err)
	}
	return cfgSet, nil
}

func applyDaemonConfig(cfg *daemonConfigFile, fs *flag.FlagSet, cliSet map[string]bool) (map[string]bool, error) {
	cfgSet := make(map[string]bool)
	setRaw := func(name, val string) error {
		cfgSet[name] = true
		if cliSet[name] {
			return nil
		}
		if err := fs.Set(name, val); err != nil {
			return fmt.Errorf("flag -%s: %w", name, err)
		}
		return nil
	}
	setStr := func(name string, p *string) error {
		if p == nil {
			return nil
		}
		return setRaw(name, *p)
	}
	setBool := func(name string, p *bool) error {
		if p == nil {
			return nil
		}
		return setRaw(name, strconv.FormatBool(*p))
	}
	setInt := func(name string, p *int) error {
		if p == nil {
			return nil
		}
		return setRaw(name, strconv.Itoa(*p))
	}
	setFloat := func(name string, p *float64) error {
		if p == nil {
			return nil
		}
		return setRaw(name, strconv.FormatFloat(*p, 'g', -1, 64))
	}
	setList := func(name string, s stringOrSlice) error {
		if !s.set {
			return nil
		}
		return setRaw(name, s.value)
	}

	steps := []func() error{
		func() error { return setStr("state", cfg.State) },
		func() error { return setBool("require-joined", cfg.RequireJoined) },
		func() error { return setStr("ipc", cfg.IPC) },
		func() error { return setStr("api", cfg.API) },
		func() error { return setBool("insecure-remote-api", cfg.InsecureRemoteAPI) },
		func() error { return setStr("udp", cfg.UDP) },
		func() error { return setStr("tcp", cfg.TCP) },
		func() error { return setStr("hy2", cfg.HY2) },
		func() error { return setStr("anytls", cfg.AnyTLS) },
		func() error { return setBool("upnp", cfg.UPnP) },
		func() error { return setBool("lan-discovery", cfg.LANDiscovery) },
		func() error { return setBool("public-stun", cfg.PublicSTUN) },
		func() error { return setList("stun-servers", cfg.STUNServers) },
		func() error { return setStr("tun", cfg.TUN) },
		func() error { return setStr("ifname", cfg.IfName) },
		func() error { return setInt("mtu", cfg.MTU) },
		func() error { return setStr("exit-forwarding", cfg.ExitForwarding) },
		func() error { return setList("exit-upstream", cfg.ExitUpstream) },
		func() error { return setStr("sub2proxy", cfg.Sub2Proxy) },
		func() error { return setStr("exit-upstream-mode", cfg.ExitUpstreamMode) },
		func() error { return setList("exit-upstream-dns", cfg.ExitUpstreamDNS) },
		func() error { return setStr("relay-mode", cfg.RelayMode) },
		func() error { return setFloat("relay-max-mbps", cfg.RelayMaxMbps) },
		func() error { return setBool("can-relay", cfg.CanRelay) },
		func() error { return setStr("server", cfg.Server) },
		func() error { return setStr("auth-key", cfg.AuthKey) },
		func() error { return setStr("hostname", cfg.Hostname) },
		func() error { return setList("advertise-routes", cfg.AdvertiseRoutes) },
		func() error { return setBool("advertise-exit-node", cfg.AdvertiseExitNode) },
		func() error { return setStr("exit-node", cfg.ExitNode) },
		func() error { return setBool("allow-lan-access", cfg.AllowLANAccess) },
		func() error { return setList("exit-bypass", cfg.ExitBypass) },
		func() error { return setList("exit-bypass-domains", cfg.ExitBypassDomains) },
		func() error { return setBool("exit-bypass-cn", cfg.ExitBypassCN) },
		func() error { return setList("exit-bypass-dns", cfg.ExitBypassDNS) },
		func() error { return setStr("tls-ca", cfg.TLSCA) },
		func() error { return setBool("insecure-http", cfg.InsecureHTTP) },
		func() error { return setStr("control-lease-ttl", cfg.ControlLeaseTTL) },
		func() error { return setStr("trusted-dir", cfg.TrustedDir) },
		func() error { return setBool("saved-listeners", cfg.SavedListeners) },
		func() error { return setBool("live-listeners", cfg.LiveListeners) },
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return nil, err
		}
	}
	return cfgSet, nil
}
