package types

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// TransportListeners defines the desired direct listeners. Empty means off;
// a host:port with port 0 asks the OS to select a port.
type TransportListeners struct {
	UDP    string `json:"udp"`
	HY2    string `json:"hy2"`
	AnyTLS string `json:"anytls"`
	TCP    string `json:"tcp"`
}

func (l TransportListeners) Address(proto TransportProto) string {
	switch proto {
	case ProtoUDP:
		return l.UDP
	case ProtoHY2:
		return l.HY2
	case ProtoAnyTLS:
		return l.AnyTLS
	case ProtoTCP:
		return l.TCP
	default:
		return ""
	}
}

func (l TransportListeners) Validate() error {
	for _, protocol := range PeerTransports() {
		addr := l.Address(protocol)
		if addr == "" {
			continue
		}
		host, port, err := net.SplitHostPort(addr)
		if err == nil && !strings.ContainsAny(host, " \t\r\n") {
			_, err = strconv.ParseUint(port, 10, 16)
			if err == nil && !strings.HasPrefix(port, "+") {
				continue
			}
		}
		return fmt.Errorf("%s listener: expected host:port with a port from 0 through 65535", protocol)
	}
	return nil
}
