package client

import (
	"context"
	"net/http"

	"github.com/ackwrap/acktier/pkg/types"
)

func (c *DaemonClient) InternetExits(ctx context.Context, target string) (types.ExitChoices, error) {
	var out types.ExitChoices
	err := c.doJSON(ctx, http.MethodPost, "/local/v1/exit-choices", map[string]string{"target": target}, &out)
	return out, err
}

func (c *DaemonClient) SelectInternetExit(ctx context.Context, target, expected, id string) error {
	return c.doJSON(ctx, http.MethodPost, "/local/v1/exit-choices", map[string]string{"target": target, "expected": expected, "id": id}, nil)
}

func (c *DaemonClient) ExitPublication(ctx context.Context, cfg *types.ExitPublication) (types.ExitPublication, error) {
	var out types.ExitPublication
	method := http.MethodGet
	if cfg != nil {
		method = http.MethodPut
	}
	err := c.doJSON(ctx, method, "/local/v1/exit-publication", cfg, &out)
	return out, err
}
