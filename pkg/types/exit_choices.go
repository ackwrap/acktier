package types

// ExitPublication is private to the exit. Neither URLs nor credentials belong
// in a peer advertisement or catalogue response.
type ExitPublication struct {
	Enabled     bool             `json:"enabled"`
	AllowDirect bool             `json:"allowDirect"`
	Feed        string           `json:"feed,omitempty"`
	Custom      []NamedExitProxy `json:"custom,omitempty"`
}

type NamedExitProxy struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	URL  string `json:"url"`
}

type ExitChoice struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Name        string `json:"name"`
	Port        string `json:"port,omitempty"`
	Status      string `json:"status,omitempty"`
	TCPVerified bool   `json:"tcpVerified,omitempty"`
	UDPVerified bool   `json:"udpVerified,omitempty"`
}

type ExitChoices struct {
	Enabled  bool         `json:"enabled"`
	Selected string       `json:"selected,omitempty"`
	Choices  []ExitChoice `json:"choices"`
}
