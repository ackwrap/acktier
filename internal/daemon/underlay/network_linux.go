//go:build linux

package underlay

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"github.com/ackwrap/acktier/internal/daemon/dns"
	"golang.org/x/sys/unix"
)

func bindSocket(raw syscall.RawConn, _ string, _ netip.Addr, _ *Snapshot, _ bool) error {
	return setSocketMark(raw, SocketMark)
}

func bindListenerSocket(raw syscall.RawConn, _ netip.Addr, _ *Snapshot, active bool) error {
	mark := 0
	if active {
		mark = SocketMark
	}
	return setSocketMark(raw, mark)
}

func setSocketMark(raw syscall.RawConn, mark int) error {
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark)
	}); err != nil {
		return err
	}
	return sockErr
}

func discover(ctx context.Context, tunnel string) (*Snapshot, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	index := make(map[string]int)
	for _, iface := range ifaces {
		if usableInterface(iface, tunnel) {
			index[iface.Name] = iface.Index
		}
	}
	s := new(Snapshot)
	for _, family := range []string{"-4", "-6"} {
		out, err := exec.CommandContext(ctx, "ip", "-j", "-N", family, "route", "show", "table", "all").Output()
		if err != nil {
			// The IPv6 main table can be absent with IPv6 disabled.
			if e, ok := err.(*exec.ExitError); ok && strings.Contains(string(e.Stderr), "FIB table does not exist") {
				continue
			}
			return nil, fmt.Errorf("read physical IP routes: %w", err)
		}
		var routes []struct {
			Dst     string `json:"dst"`
			Dev     string `json:"dev"`
			Table   string `json:"table"`
			Gateway string `json:"gateway"`
			Metric  uint64 `json:"metric"`
		}
		if err := json.Unmarshal(out, &routes); err != nil {
			return nil, fmt.Errorf("parse physical IP routes: %w", err)
		}
		for _, route := range routes {
			if index[route.Dev] == 0 {
				continue
			}
			destination := route.Dst
			if destination == "default" {
				destination = "0.0.0.0/0"
				if family == "-6" {
					destination = "::/0"
				}
			}
			prefix, err := netip.ParsePrefix(destination)
			if err != nil {
				addr, err := netip.ParseAddr(destination)
				if err != nil {
					continue
				}
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			}
			gateway, _ := netip.ParseAddr(route.Gateway)
			r := Route{Prefix: prefix, Interface: index[route.Dev], Gateway: gateway, Metric: route.Metric}
			switch route.Table {
			case "", "main", "254":
				s.Routes = append(s.Routes, r)
			default:
				r.Table = route.Table
				s.OtherRoutes = append(s.OtherRoutes, r)
			}
		}
	}
	// The first file contains real upstreams on systemd-resolved hosts;
	// /etc/resolv.conf often contains only the loopback stub.
	for _, path := range []string{"/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"} {
		var data []byte
		var err error
		if path == "/etc/resolv.conf" {
			data, err = dns.ReadPhysicalResolvConf()
		} else {
			data, err = os.ReadFile(path)
		}
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(bytes.NewReader(data))
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) >= 2 && fields[0] == "nameserver" {
				s.DNS = appendDNS(s.DNS, fields[1])
				if path == "/etc/resolv.conf" {
					ip, _ := netip.ParseAddr(fields[1])
					if validHostResolver(ip) {
						s.HostDNS = append(s.HostDNS, ip)
					}
				}
			}
		}
	}
	return s, nil
}

func watchRouteChanges(ctx context.Context, notify func()) func() {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return func() {}
	}
	groups := uint32(unix.RTMGRP_IPV4_ROUTE | unix.RTMGRP_IPV6_ROUTE | unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV6_IFADDR | unix.RTMGRP_LINK)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups}); err != nil {
		_ = unix.Close(fd)
		return func() {}
	}
	return readRouteEvents(ctx, fd, notify)
}
