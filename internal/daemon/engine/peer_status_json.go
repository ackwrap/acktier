package engine

import "encoding/json"

type peerStatusFields PeerStatus

type peerStatusJSON struct {
	*peerStatusFields
	LossRate *float64 `json:"lossRate,omitempty"`
}

func (p PeerStatus) MarshalJSON() ([]byte, error) {
	wire := peerStatusJSON{peerStatusFields: (*peerStatusFields)(&p)}
	if p.LossMeasured || p.LossRate != 0 {
		wire.LossRate = &p.LossRate
	}
	return json.Marshal(wire)
}

func (p *PeerStatus) UnmarshalJSON(data []byte) error {
	wire := peerStatusJSON{peerStatusFields: (*peerStatusFields)(p)}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	if wire.LossRate != nil {
		p.LossRate, p.LossMeasured = *wire.LossRate, true
	}
	return nil
}
