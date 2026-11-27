package dns

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"time"
)

type resolverTarget struct {
	address netip.Addr
}

func (d *resolverTarget) SetResolver(address netip.Addr) {
	d.address = address
}

func (d *resolverTarget) resolverAddr() netip.Addr {
	if d.address.IsValid() {
		return d.address
	}
	return MagicDNSIPv4
}

func dnsCommand(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}
