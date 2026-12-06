package main

import (
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/ackwrap/acktier/pkg/client"
)

// One per engine instance. Serialize hot updates with the restart snapshot so
// rollback restores the most recently accepted options.
type desktopRuntimeOptions struct {
	path       string
	mu         sync.Mutex
	restarting bool
	changed    bool
	previous   []byte
}

func (o *desktopRuntimeOptions) prepareRestart(raw string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if raw != "" {
		old, err := os.ReadFile(desktopOptionsPath(o.path))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := writeDesktopOptions(o.path, raw); err != nil {
			return err
		}
		o.previous = old
		o.changed = string(old) != raw
	}
	o.restarting = true
	return nil
}

func (o *desktopRuntimeOptions) saveLive(u client.RuntimeConfigUpdate) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.restarting {
		return errors.New("daemon restart in progress")
	}
	if u.RelayMode == nil && u.CanRelay == nil && u.MaxRelayMbps == nil && u.ControlLeaseTTL == nil && u.EnableUPnP == nil && u.EnableLANDiscovery == nil {
		return nil
	}
	raw, err := os.ReadFile(desktopOptionsPath(o.path))
	if errors.Is(err, os.ErrNotExist) {
		return nil // Explicit host flags (e.g. UCI) remain owned by that host.
	}
	if err != nil {
		return err
	}
	var values map[string]string
	if err := json.Unmarshal(raw, &values); err != nil {
		return err
	}
	if values == nil {
		return errors.New("expected desktop options object")
	}
	if u.RelayMode != nil {
		mode := string(*u.RelayMode)
		if mode == "" {
			mode = "auto"
		}
		values["relay-mode"], values["can-relay"] = mode, strconv.FormatBool(mode == "on")
	} else if u.CanRelay != nil {
		values["can-relay"] = strconv.FormatBool(*u.CanRelay)
		if *u.CanRelay {
			values["relay-mode"] = "on"
		} else if values["relay-mode"] == "on" {
			values["relay-mode"] = "auto"
		}
	}
	if u.MaxRelayMbps != nil {
		values["relay-max-mbps"] = strconv.FormatFloat(*u.MaxRelayMbps, 'g', -1, 64)
	}
	if u.ControlLeaseTTL != nil {
		ttl := strings.TrimSpace(*u.ControlLeaseTTL)
		if ttl == "" {
			ttl = client.DefaultControlLeaseTTL.String()
		}
		values["control-lease-ttl"] = ttl
	}
	if u.EnableUPnP != nil {
		values["upnp"] = strconv.FormatBool(*u.EnableUPnP)
	}
	if u.EnableLANDiscovery != nil {
		values["lan-discovery"] = strconv.FormatBool(*u.EnableLANDiscovery)
	}
	updated, err := json.Marshal(values)
	if err != nil {
		return err
	}
	return writeDesktopOptions(o.path, string(updated))
}
