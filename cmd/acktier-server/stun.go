package main

import (
	"log"
	"net"

	"github.com/ackwrap/acktier/internal/server/relay"
)

func startSTUNLoops(primary, alternate net.PacketConn, separatePublicIPs bool) {
	if primary == nil && alternate == nil {
		return
	}
	limiter := relay.NewSTUNRateLimiter(relay.DefaultSTUNRateLimitConfig())
	var sources relay.STUNAlternates
	if primary != nil && alternate != nil {
		sources.Port = alternate
		if separatePublicIPs {
			sources.Address, sources.Port = alternate, nil
			// The client derives the port-only endpoint from the primary
			// public IP and the configured alternate port.
			local := primary.LocalAddr().(*net.UDPAddr)
			alt := alternate.LocalAddr().(*net.UDPAddr)
			if local.Port != alt.Port {
				conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: local.IP, Port: alt.Port})
				if err != nil {
					log.Printf("STUN port-only test unavailable: %v", err)
				} else {
					sources.Port = conn
					go relay.ServeSTUNWithLimiter(conn, relay.STUNAlternates{}, limiter)
				}
			}
		}
	}
	if primary != nil {
		go relay.ServeSTUNWithLimiter(primary, sources, limiter)
	}
	if alternate != nil {
		go relay.ServeSTUNWithLimiter(alternate, relay.STUNAlternates{}, limiter)
	}
}
