package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

// prepareTrustedMember only builds a draft member. The caller reviews and
// publishes the full policy separately; unverified route hints are not copied.
func prepareTrustedMember(
	ctx context.Context, cc *client.ControllerClient, signer localSigner, trust owner.Trust, input io.Reader,
) (owner.Member, error) {
	var req struct {
		NodeKey types.PublicKey `json:"nodeKey"`
		Name    string          `json:"name"`
		Draft   owner.Policy    `json:"draft"`
	}
	const limit = owner.MaxPayload + 4096
	raw, err := io.ReadAll(io.LimitReader(input, limit+1))
	if err != nil {
		return owner.Member{}, err
	}
	if len(raw) > limit || owner.DecodeJSON(bytes.NewReader(raw), &req) != nil || req.NodeKey.IsZero() {
		return owner.Member{}, errors.New("invalid device approval request")
	}
	active, err := readTrustedActive(ctx, cc, trust, signer.LastVersion)
	if err != nil {
		return owner.Member{}, err
	}
	if active.Contains(req.NodeKey) {
		return owner.Member{}, errors.New("this device is already a signed member")
	}
	pending, err := cc.OwnerJoinRequests(ctx)
	if err != nil {
		return owner.Member{}, err
	}
	if !slices.ContainsFunc(pending, func(record types.OwnerJoinRequest) bool { return record.NodeKey == req.NodeKey }) {
		return owner.Member{}, errors.New("this join request is no longer pending")
	}
	if req.Draft.Overlay == (types.Overlay{}) {
		req.Draft.Overlay = active.Snapshot.Overlay
	}
	name := strings.ToLower(strings.TrimSpace(req.Name))
	if name == "" {
		name = "device"
	}
	member, err := nextTrustedMember(req.Draft, active.Snapshot.Members, req.NodeKey, name)
	if err != nil {
		return owner.Member{}, err
	}
	req.Draft.Members = append(req.Draft.Members, member)
	if err := req.Draft.Check(); err != nil {
		return owner.Member{}, err
	}
	return member, nil
}

func nextTrustedMember(policy owner.Policy, current []owner.Member, key types.PublicKey, baseName string) (owner.Member, error) {
	var maxID types.NodeID
	count := len(policy.Members) + len(current)
	usedNames := make(map[string]bool, count)
	usedIPs := make(map[netip.Addr]bool, 2*count)
	for _, member := range slices.Concat(policy.Members, current) {
		if member.NodeKey == key {
			return owner.Member{}, errors.New("this device is already in the policy")
		}
		maxID = max(maxID, member.ID)
		usedNames[member.Name] = true
		usedIPs[member.IPv4] = true
		if member.IPv6.IsValid() {
			usedIPs[member.IPv6] = true
		}
	}
	if maxID == ^types.NodeID(0) {
		return owner.Member{}, errors.New("member ID space exhausted")
	}
	if err := policy.Overlay.Validate(); err != nil {
		return owner.Member{}, err
	}
	name := baseName
	for suffix := 2; usedNames[name]; suffix++ {
		name = fmt.Sprintf("%s-%d", baseName, suffix)
	}
	pool, _ := policy.Overlay.Pools()
	for ip := pool.Addr().Next(); policy.Overlay.Contains(ip); ip = ip.Next() {
		pair := policy.Overlay.PairedIPv6(ip)
		if policy.Overlay.IsMemberAddr(ip) && !usedIPs[ip] && !usedIPs[pair] {
			return owner.Member{ID: maxID + 1, NodeKey: key, Name: name, IPv4: ip, IPv6: pair}, nil
		}
	}
	return owner.Member{}, errors.New("virtual IPv4 pool is exhausted")
}
