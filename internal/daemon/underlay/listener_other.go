//go:build !darwin

package underlay

import "context"

func (*Network) listenScoped(context.Context, string, string) (scopedListener, error) {
	return nil, nil
}
