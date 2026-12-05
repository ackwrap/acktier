package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"

	"github.com/ackwrap/acktier/internal/secfile"
)

const maxDesktopOptionsBytes = 64 << 10

func desktopOptionsPath(statePath string) string {
	return statePath + ".desktop-options.json"
}

func applyDesktopOptions(fs *flag.FlagSet, data []byte) error {
	if len(data) > maxDesktopOptionsBytes {
		return errors.New("desktop options file is too large")
	}
	var values map[string]string
	if err := json.Unmarshal(data, &values); err != nil {
		return fmt.Errorf("read desktop options: %w", err)
	}
	if values == nil {
		return errors.New("desktop options must be a JSON object")
	}
	for name, value := range values {
		switch name {
		case "tls-ca", "owner-trust", "tun", "ifname", "mtu", "exit-forwarding",
			"upnp", "lan-discovery", "insecure-http", "relay-mode", "can-relay",
			"relay-max-mbps", "control-lease-ttl":
			if err := fs.Set(name, value); err != nil {
				return fmt.Errorf("invalid desktop option %s: %w", name, err)
			}
		default:
			return fmt.Errorf("unsupported desktop option %q", name)
		}
	}
	return nil
}

func writeDesktopOptions(statePath, raw string) error {
	if raw == "" {
		return nil
	}
	if statePath == "" {
		return errors.New("a state file is required for desktop options")
	}
	data := []byte(raw)
	fs, opts := newDaemonFlagSet()
	if err := applyDesktopOptions(fs, data); err != nil {
		return err
	}
	if err := validateDesktopOptions(opts); err != nil {
		return err
	}
	return secfile.WritePrivate(desktopOptionsPath(statePath), data)
}

func loadDesktopOptions(statePath string, fs *flag.FlagSet) error {
	f, err := os.Open(desktopOptionsPath(statePath))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxDesktopOptionsBytes+1))
	if err != nil {
		return err
	}
	return applyDesktopOptions(fs, data)
}

func validateDesktopOptions(opts *daemonFlags) error {
	switch opts.tunMode {
	case "auto", "os", "memory":
	default:
		return fmt.Errorf("invalid TUN mode %q", opts.tunMode)
	}
	switch opts.relayMode {
	case "auto", "on", "off":
	default:
		return fmt.Errorf("invalid relay mode %q", opts.relayMode)
	}
	switch opts.exitForwarding {
	case "auto", "userspace", "kernel":
	default:
		return fmt.Errorf("invalid gateway forwarding mode %q", opts.exitForwarding)
	}
	if opts.mtu < 1280 || opts.mtu > 65535 {
		return fmt.Errorf("invalid tunnel MTU %d: expected 1280–65535", opts.mtu)
	}
	if math.IsNaN(opts.maxRelayMbps) || math.IsInf(opts.maxRelayMbps, 0) || opts.maxRelayMbps < 0 {
		return errors.New("relay limit must be a finite, non-negative number")
	}
	return nil
}
