//go:build !linux

package kernelforward

import (
	"errors"

	"github.com/ackwrap/acktier/internal/daemon/tun"
)

func New(int, func([]byte)) (Forwarder, error) {
	return nil, errors.New("kernel exit forwarding requires Linux")
}

func NewBatch(int, func([][]byte)) (Forwarder, error) {
	return nil, errors.New("kernel exit forwarding requires Linux")
}

func NewAuto(int, func([]byte)) Forwarder {
	return nil
}

func NewAutoBatch(int, func([][]byte)) Forwarder {
	return nil
}

func RecoverStale(tun.Device) error { return nil }
