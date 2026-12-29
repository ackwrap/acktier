package types

import "errors"

// ICMPSimulation controls local system pings to public IPs via an exit node.
type ICMPSimulation struct {
	Enabled bool `json:"enabled"`
	MinMS   int  `json:"minMs"`
	MaxMS   int  `json:"maxMs"`
}

func (c ICMPSimulation) Validate() error {
	if c.MinMS < 1 || c.MaxMS > 60000 || c.MinMS > c.MaxMS {
		return errors.New("ICMP delay must satisfy 1 <= minMs <= maxMs <= 60000")
	}
	return nil
}
