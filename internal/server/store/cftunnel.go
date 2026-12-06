package store

import (
	"errors"
	"strings"
	"time"
)

var ErrInvalidCFTunnelMode = errors.New("store: invalid cloudflare tunnel mode")

// CFTunnelConfig stores the center's Cloudflare Tunnel configuration in SQLite.
// Token is sensitive and must never be returned by admin read endpoints or logged.
type CFTunnelConfig struct {
	Mode         string    `json:"mode"`
	Token        string    `json:"token,omitempty"`
	PublicHost   string    `json:"publicHost,omitempty"`
	AutoDownload bool      `json:"autoDownload"`
	Revision     uint64    `json:"revision,omitempty"`
	UpdatedAt    time.Time `json:"updatedAt,omitzero"`
}

func defaultCFTunnelConfig() CFTunnelConfig {
	return CFTunnelConfig{
		Mode:         "off",
		AutoDownload: true,
	}
}

func validCFTunnelMode(mode string) bool {
	switch mode {
	case "", "off", "quick", "named":
		return true
	default:
		return false
	}
}

func normalizeCFTunnelConfig(cfg CFTunnelConfig) (CFTunnelConfig, error) {
	cfg.Mode = strings.ToLower(strings.TrimSpace(cfg.Mode))
	if cfg.Mode == "" {
		cfg.Mode = "off"
	}
	if !validCFTunnelMode(cfg.Mode) {
		return CFTunnelConfig{}, ErrInvalidCFTunnelMode
	}
	cfg.Token = strings.TrimSpace(cfg.Token)
	cfg.PublicHost = strings.TrimSpace(cfg.PublicHost)
	return cfg, nil
}

// CFTunnel returns the persisted Cloudflare Tunnel configuration, or the
// default ("off", AutoDownload=true) when unset.
func (s *FileStore) CFTunnel() CFTunnelConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.data.CFTunnel == nil {
		return defaultCFTunnelConfig()
	}
	cfg := *s.data.CFTunnel
	if cfg.Mode == "" {
		cfg.Mode = "off"
	}
	return cfg
}

// SaveCFTunnel atomically persists the Cloudflare Tunnel configuration to
// settings["cfTunnel"] in SQLite along with any optional audit entries.
func (s *FileStore) SaveCFTunnel(cfg CFTunnelConfig, audit ...AuditEntry) error {
	clean, err := normalizeCFTunnelConfig(cfg)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.finishWrite()
	prev := s.data.CFTunnel
	var prevAt time.Time
	var prevRev uint64
	if prev != nil {
		prevAt = prev.UpdatedAt
		prevRev = prev.Revision
	}
	clean.UpdatedAt = nextMonotonicTime(prevAt, time.Now())
	clean.Revision = prevRev + 1
	s.data.CFTunnel = &clean
	if err := s.commitLocked(stateChange{cfTunnel: true}, audit...); err != nil {
		s.data.CFTunnel = prev
		return err
	}
	return nil
}
