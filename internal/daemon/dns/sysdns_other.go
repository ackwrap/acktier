//go:build !linux && !darwin && !windows

package dns

import "errors"

type SystemDNS struct{ resolverTarget }

func (*SystemDNS) Enable(string) error { return errors.New("system DNS configuration is unsupported") }
func (*SystemDNS) Disable() error      { return nil }
func (*SystemDNS) Refresh() error      { return nil }
