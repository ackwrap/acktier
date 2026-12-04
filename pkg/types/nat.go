package types

// NATReport contains diagnostic observations, not routing or authorization data.
type NATReport struct {
	Type      string `json:"type"`
	Mapping   string `json:"mapping,omitempty"`
	Filtering string `json:"filtering,omitempty"`
}

const (
	NATMappingNoReply        = "no-reply"
	NATMappingSingleEndpoint = "single-endpoint"
	NATMappingUnchanged      = "unchanged-tested-endpoints"
	NATMappingSameAddress    = "unchanged-same-address"
	NATMappingIndependent    = "endpoint-independent"
	NATMappingDependent      = "destination-dependent"
	NATMappingPublic         = "public-address"

	NATFilteringIndependent       = "endpoint-independent"
	NATFilteringAddressRestricted = "address-restricted"
	NATFilteringPortRestricted    = "port-restricted"
	NATFilteringOtherPortAllowed  = "other-port-allowed"
	NATFilteringOtherAddrAllowed  = "other-address-allowed"
	NATFilteringOtherAddrBlocked  = "other-address-blocked"
)

// ClassifyNAT accepts only defined observations and derives the displayed type.
// Two ports on one IP do not establish a full cone or address-restricted cone.
func ClassifyNAT(mapping, filtering string) NATReport {
	switch mapping {
	case NATMappingNoReply, NATMappingSingleEndpoint, NATMappingUnchanged, NATMappingSameAddress,
		NATMappingIndependent, NATMappingDependent, NATMappingPublic:
	default:
		mapping = ""
	}
	switch filtering {
	case NATFilteringIndependent, NATFilteringAddressRestricted, NATFilteringPortRestricted, NATFilteringOtherPortAllowed,
		NATFilteringOtherAddrAllowed, NATFilteringOtherAddrBlocked:
	default:
		filtering = ""
	}
	result := NATReport{Type: "unconfirmed", Mapping: mapping, Filtering: filtering}
	switch {
	case mapping == NATMappingNoReply:
		result.Type = "no-reply"
		result.Filtering = ""
	case mapping == NATMappingPublic:
		result.Type = "public-address"
	case mapping == NATMappingDependent:
		result.Type = "symmetric"
	case mapping == NATMappingIndependent && filtering == NATFilteringIndependent:
		result.Type = "full-cone"
	case mapping == NATMappingIndependent && filtering == NATFilteringAddressRestricted:
		result.Type = "address-restricted-cone"
	case mapping == NATMappingIndependent && filtering == NATFilteringPortRestricted:
		result.Type = "port-restricted-cone"
	case filtering == NATFilteringPortRestricted:
		result.Type = "port-restricted"
	}
	return result
}
