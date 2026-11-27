//go:build !linux

package kernelforward

import "errors"

func New(int, func([]byte)) (Forwarder, error) {
	return nil, errors.New("kernel exit forwarding requires Linux")
}

func NewAuto(int, func([]byte)) Forwarder {
	return nil
}
