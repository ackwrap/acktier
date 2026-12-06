package store

import (
	"errors"
	"net/netip"
)

var ErrTenantNodeQuota = errors.New("tenant node quota exceeded")

func (data *snapshot) checkNodeQuota(maxNodes int) error {
	if maxNodes == 0 || len(data.Nodes) <= maxNodes {
		return nil
	}
	active := 0
	for _, sn := range data.Nodes {
		if !sn.Node.KeyRevoked {
			active++
		}
	}
	if active > maxNodes {
		return ErrTenantNodeQuota
	}
	return nil
}

func (s *FileStore) allocateNodeAddressLocked(allocate func() (netip.Addr, netip.Addr, error)) (netip.Addr, netip.Addr, error) {
	if s.backend == nil {
		return allocate()
	}
	// Each center has a local allocator. An address reserved by another
	// instance is authoritative even if this allocator has never seen it.
	occupied := make(map[netip.Addr]bool, len(s.data.Nodes))
	for _, sn := range s.data.Nodes {
		if v4 := sn.Node.IPv4; v4.IsValid() {
			occupied[v4] = true
		}
	}
	for range len(occupied) + 1 {
		v4, v6, err := allocate()
		if err != nil || !occupied[v4] {
			return v4, v6, err
		}
	}
	return netip.Addr{}, netip.Addr{}, errors.New("allocator repeatedly returned an occupied address")
}
