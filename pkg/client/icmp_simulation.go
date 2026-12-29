package client

import (
	"context"
	"net/http"

	"github.com/ackwrap/acktier/pkg/types"
)

func (n *Node) SetICMPSimulation(cfg types.ICMPSimulation) error {
	return n.eng.SetICMPSimulation(cfg)
}

func (c *DaemonClient) SetICMPSimulation(ctx context.Context, cfg types.ICMPSimulation) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	return c.doJSON(ctx, http.MethodPut, "/local/v1/icmp-simulation", cfg, nil)
}
