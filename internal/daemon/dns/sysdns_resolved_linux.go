package dns

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
)

type resolvedDomain struct {
	ifindex   int
	name      string
	routeOnly bool
}

func (d *SystemDNS) syncResolved(initial bool) error {
	iface, err := net.InterfaceByName(d.resolvedLink)
	if err != nil {
		return err
	}
	scopes, err := readResolvedDomains()
	if err != nil {
		return err
	}
	current, desired := resolvedExitDomains(scopes, iface.Index)
	addr := d.resolverAddr()
	if !initial && d.resolvedAddr == addr && slices.Equal(current, desired) {
		return nil
	}

	name := d.resolvedLink
	// A more specific physical scope would win over ~. alone. Copy the
	// suffixes onto the TUN so it also qualifies for each query. The exit's
	// DNS guard prevents queries from leaving on the other links.
	for _, args := range [][]string{
		{"dns", name, addr.String()},
		{"default-route", name, "yes"},
		{"dnssec", name, "no"},
		{"dnsovertls", name, "no"},
		append([]string{"--", "domain", name}, desired...),
		{"flush-caches"},
	} {
		if _, err := dnsCommand("resolvectl", args...); err != nil {
			return err
		}
	}
	d.resolvedAddr = addr
	return nil
}

func readResolvedDomains() ([]resolvedDomain, error) {
	// Read the typed property, which includes global domains (index zero)
	// and preserves the distinction between search and route-only domains.
	const service = "org.freedesktop.resolve1"
	out, err := dnsCommand("busctl", "--system", "--json=short", "get-property",
		service, "/org/freedesktop/resolve1", service+".Manager", "Domains")
	if err != nil {
		return nil, err
	}
	var result struct {
		Type string              `json:"type"`
		Data [][]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		return nil, fmt.Errorf("decode systemd-resolved DNS domains: %w", err)
	}
	if result.Type != "a(isb)" {
		return nil, fmt.Errorf("unexpected systemd-resolved Domains type %q", result.Type)
	}
	scopes := make([]resolvedDomain, 0, len(result.Data))
	for _, row := range result.Data {
		if len(row) != 3 {
			return nil, errors.New("invalid systemd-resolved DNS domain entry")
		}
		var scope resolvedDomain
		if err := errors.Join(json.Unmarshal(row[0], &scope.ifindex), json.Unmarshal(row[1], &scope.name), json.Unmarshal(row[2], &scope.routeOnly)); err != nil {
			return nil, fmt.Errorf("decode systemd-resolved DNS domain entry: %w", err)
		}
		scopes = append(scopes, scope)
	}
	return scopes, nil
}

func resolvedExitDomains(scopes []resolvedDomain, tunnelIndex int) (current, desired []string) {
	desired = []string{"~."}
	index := map[string]int{".": 0}
	for _, scope := range scopes {
		domain := scope.name
		if scope.routeOnly {
			domain = "~" + domain
		}
		if scope.ifindex == tunnelIndex {
			current = append(current, domain)
			continue
		}
		key := strings.ToLower(scope.name)
		if existing, ok := index[key]; ok {
			if existing != 0 && !scope.routeOnly {
				desired[existing] = domain // A search domain is also a routing domain.
			}
			continue
		}
		index[key] = len(desired)
		desired = append(desired, domain)
	}
	return current, desired
}
