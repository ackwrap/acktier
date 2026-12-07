package exitupstream

import (
	"errors"
	"slices"
	"strings"
)

// Status is editable but never contains credentials. Resolve its placeholders
// against this manager's configuration, never against the fetched proxy pool.
func (m *Manager) resolveDisplayedConfigLocked(cfg Config) (Config, error) {
	feed := strings.TrimSpace(cfg.Sub2ProxyURL)
	switch {
	case feed != "" && feed == m.sub2ProxyShown:
		cfg.Sub2ProxyURL = m.sub2ProxyRaw
	case strings.Contains(feed, "://***@") || strings.HasSuffix(feed, "?***"):
		return Config{}, errors.New("masked feed URL does not match the saved feed; re-enter the URL")
	}
	displayed := make([]string, len(m.staticPool))
	for i, p := range m.staticPool {
		displayed[i] = p.RedactedURL()
	}
	if slices.Equal(cfg.Proxies, displayed) {
		cfg.Proxies = make([]string, len(m.staticPool))
		for i, p := range m.staticPool {
			cfg.Proxies[i] = p.RawURL
		}
		return cfg, nil
	}
	cfg.Proxies = slices.Clone(cfg.Proxies)
	for i, raw := range cfg.Proxies {
		raw = strings.TrimSpace(raw)
		if !strings.Contains(raw, "://***@") {
			continue
		}
		var matched string
		for j, shown := range displayed {
			if shown != raw {
				continue
			}
			if matched != "" {
				return Config{}, errors.New("multiple saved proxies match this masked address; re-enter the credentials")
			}
			matched = m.staticPool[j].RawURL
		}
		if matched == "" {
			return Config{}, errors.New("masked proxy address does not match a saved proxy; re-enter the credentials")
		}
		cfg.Proxies[i] = matched
	}
	return cfg, nil
}
