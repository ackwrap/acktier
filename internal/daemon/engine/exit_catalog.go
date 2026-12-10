package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/ackwrap/acktier/internal/daemon/exitupstream"
	"github.com/ackwrap/acktier/internal/daemon/kernelforward"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/pkg/types"
)

const directChoice = "direct"
const savedSecret = "(unchanged)"

var customChoiceID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
var errChoiceUnavailable = errors.New("selected Internet exit is unavailable")

type publishedExit struct {
	choice types.ExitChoice
	proxy  exitupstream.ProxySpec
}

type exitDirectory struct {
	edit            sync.Mutex
	mu              sync.RWMutex
	cfg             types.ExitPublication
	static, feed    map[string]publishedExit
	selected        map[string]string
	revisions       map[string]uint64 // compare-and-set tokens, scoped to this daemon lifetime
	initialRevision uint64
	userspace       atomic.Bool
	wait            sync.Map // request nonce -> *choiceWait
	workers         chan struct{}
}

func choiceNameValid(s string) bool {
	return strings.TrimSpace(s) != "" && utf8.ValidString(s) && len(s) <= 128 && !strings.ContainsAny(s, "\x00\r\n")
}

func preparePublication(cfg types.ExitPublication, old types.ExitPublication) (types.ExitPublication, map[string]publishedExit, error) {
	if cfg.Feed == savedSecret {
		cfg.Feed = old.Feed
	}
	if cfg.Feed != "" {
		if _, _, err := exitupstream.NormalizeSub2ProxyURL(cfg.Feed); err != nil {
			return cfg, nil, err
		}
	}
	if len(cfg.Custom) > 256 {
		return cfg, nil, errors.New("too many custom proxies")
	}
	cfg.Custom = slices.Clone(cfg.Custom)
	out := make(map[string]publishedExit)
	if cfg.AllowDirect {
		out[directChoice] = publishedExit{choice: types.ExitChoice{ID: directChoice, Kind: "direct", Name: "Direct"}}
	}
	for i, p := range cfg.Custom {
		id := "custom:" + p.ID
		if _, dup := out[id]; dup || !customChoiceID.MatchString(p.ID) || !choiceNameValid(p.Name) {
			return cfg, nil, errors.New("each custom proxy requires a unique ID and display name")
		}
		if p.URL == savedSecret {
			for _, prev := range old.Custom {
				if prev.ID == p.ID {
					p.URL = prev.URL
					break
				}
			}
		}
		spec, err := exitupstream.ParseProxyURL(p.URL)
		if err != nil {
			return cfg, nil, err
		}
		cfg.Custom[i].URL = spec.RawURL
		out[id] = publishedExit{types.ExitChoice{ID: id, Kind: "custom", Name: p.Name, Status: "unknown"}, spec}
	}
	return cfg, out, nil
}

func (e *Engine) ExitPublication() types.ExitPublication {
	d := &e.directory
	d.mu.RLock()
	defer d.mu.RUnlock()
	cfg := d.cfg
	cfg.Custom = slices.Clone(cfg.Custom)
	for i := range cfg.Custom {
		cfg.Custom[i].URL = savedSecret
	}
	if cfg.Feed != "" {
		cfg.Feed = savedSecret
	}
	return cfg
}

func (e *Engine) initExitDirectory(st state.ConfigState) error {
	d := &e.directory
	cfg, entries, err := preparePublication(st.ExitPublication, types.ExitPublication{})
	if err != nil {
		return err
	}
	if (cfg.Enabled || len(st.ExitChoices) > 0) && e.forwardingMode == kernelforward.ModeKernel {
		return errors.New(errExitUpstreamKernelMode)
	}
	d.cfg, d.static, d.selected = cfg, entries, maps.Clone(st.ExitChoices)
	d.workers = make(chan struct{}, 8)
	d.revisions = make(map[string]uint64)
	d.initialRevision = cryptoRandUint64()
	d.userspace.Store(cfg.Enabled || len(d.selected) > 0)
	return nil
}

func (e *Engine) SetExitPublication(cfg types.ExitPublication) error {
	d := &e.directory
	d.edit.Lock()
	defer d.edit.Unlock()
	if cfg.Enabled && e.forwardingMode == kernelforward.ModeKernel {
		return errors.New(errExitUpstreamKernelMode)
	}
	cfg, entries, err := preparePublication(cfg, d.cfg)
	if err != nil {
		return err
	}
	if err := e.stateMgr.Update(func(s *state.ConfigState) { s.ExitPublication = cfg }); err != nil {
		return err
	}
	d.mu.Lock()
	oldCfg, oldStatic := d.cfg, d.static
	for id, current := range entries {
		if prev, ok := oldStatic[id]; ok && prev.proxy.RawURL == current.proxy.RawURL {
			current.choice.TCPVerified = prev.choice.TCPVerified
			current.choice.UDPVerified = prev.choice.UDPVerified
			entries[id] = current
		}
	}
	d.cfg, d.static = cfg, entries
	feedChanged := oldCfg.Feed != cfg.Feed || oldCfg.Enabled != cfg.Enabled
	if feedChanged {
		d.feed = nil
	}
	var reset []string
	for peer, id := range d.selected {
		_, wasPublished := oldStatic[id]
		_, published := entries[id]
		if cfg.Enabled != oldCfg.Enabled || wasPublished != published || oldStatic[id].proxy.RawURL != entries[id].proxy.RawURL || (feedChanged && strings.HasPrefix(id, "feed:")) {
			reset = append(reset, peer)
		}
	}
	d.userspace.Store(cfg.Enabled || len(d.selected) > 0)
	d.mu.Unlock()
	e.syncKernelGatewayForExitUpstream()
	for _, key := range reset {
		e.resetChoiceFlows(key)
	}
	select {
	case e.feedWake <- struct{}{}:
	default:
	}
	return nil
}

func feedChoices(specs []exitupstream.ProxySpec) map[string]publishedExit {
	out := make(map[string]publishedExit)
	duplicates := make(map[string]bool)
	for _, p := range specs {
		kind, name, identity := "node", p.NodeName, p.NodeUID
		if p.BindType == "group" {
			kind, name, identity = "group", p.GroupName, p.GroupName
		}
		if identity == "" || !choiceNameValid(name) {
			continue
		}
		hash := sha256.Sum256([]byte(kind + "\x00" + p.PoolName + "\x00" + identity))
		id := "feed:" + hex.EncodeToString(hash[:16])
		if _, ok := out[id]; ok {
			duplicates[id] = true
			continue
		}
		_, port, _ := net.SplitHostPort(p.Addr)
		status := "unknown"
		switch p.Status {
		case "alive", "ok", "verified":
			status = "alive"
		case "dead", "failed", "error":
			status = "unavailable"
		}
		out[id] = publishedExit{types.ExitChoice{ID: id, Kind: kind, Name: name, Port: port, Status: status}, p}
	}
	for id := range duplicates {
		delete(out, id)
	}
	return out
}

func (e *Engine) watchExitFeed() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		d := &e.directory
		d.mu.RLock()
		url, enabled := d.cfg.Feed, d.cfg.Enabled
		d.mu.RUnlock()
		if enabled && url != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			specs, err := exitupstream.FetchSub2ProxyPool(ctx, nil, url)
			cancel()
			entries := feedChoices(specs)
			if err != nil {
				entries = nil
			}
			var reset []string
			d.mu.Lock()
			if d.cfg.Enabled && d.cfg.Feed == url {
				for key, id := range d.selected {
					if strings.HasPrefix(id, "feed:") && (d.feed[id].proxy.RawURL != entries[id].proxy.RawURL || d.feed[id].choice.Status != entries[id].choice.Status) {
						reset = append(reset, key)
					}
				}
				for id, current := range entries {
					if old := d.feed[id]; old.proxy.RawURL == current.proxy.RawURL && current.choice.Status != "unavailable" {
						current.choice.TCPVerified = old.choice.TCPVerified
						current.choice.UDPVerified = old.choice.UDPVerified
						entries[id] = current
					}
				}
				d.feed = entries
			}
			d.mu.Unlock()
			for _, key := range reset {
				e.resetChoiceFlows(key)
			}
		}
		select {
		case <-e.closedCh:
			return
		case <-e.feedWake:
		case <-t.C:
		}
	}
}

func (d *exitDirectory) lookupLocked(id string) (publishedExit, bool) {
	if !d.cfg.Enabled {
		return publishedExit{}, false
	}
	p, ok := d.static[id]
	if !ok {
		p, ok = d.feed[id]
	}
	return p, ok && p.choice.Status != "unavailable"
}

func (e *Engine) selectedChoice(peer types.PublicKey) (string, exitupstream.ProxySpec, error) {
	d := &e.directory
	if !d.userspace.Load() {
		return "", exitupstream.ProxySpec{}, nil
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	id := d.selected[peer.String()]
	if id == "" {
		return "", exitupstream.ProxySpec{}, nil
	}
	entry, ok := d.lookupLocked(id)
	if !ok {
		return id, exitupstream.ProxySpec{}, errChoiceUnavailable
	}
	return id, entry.proxy, nil
}

func (e *Engine) choiceForSource(src netip.Addr) (string, exitupstream.ProxySpec, error) {
	if !e.directory.userspace.Load() {
		return "", exitupstream.ProxySpec{}, nil
	}
	e.mu.RLock()
	pr := e.peersByIP[src.Unmap()]
	e.mu.RUnlock()
	if pr == nil {
		return "", exitupstream.ProxySpec{}, errChoiceUnavailable
	}
	return e.selectedChoice(pr.nodeKey)
}

func (e *Engine) dialChoiceFlow(ctx context.Context, network string, src, dst netip.AddrPort) (net.Conn, error) {
	var peer types.PublicKey
	if e.directory.userspace.Load() {
		e.mu.RLock()
		pr := e.peersByIP[src.Addr().Unmap()]
		e.mu.RUnlock()
		if pr == nil {
			return nil, errChoiceUnavailable
		}
		peer = pr.nodeKey
	}
	return e.dialPeerFlow(ctx, network, peer, dst)
}

func (e *Engine) dialPeerFlow(ctx context.Context, network string, peer types.PublicKey, dst netip.AddrPort) (net.Conn, error) {
	address := dst.String()
	if e.directory.userspace.Load() && !e.isApprovedSubnetAddress(address) {
		if peer.IsZero() {
			return nil, errChoiceUnavailable
		}
		id, proxy, err := e.selectedChoice(peer)
		switch {
		case err != nil:
			return nil, err
		case id == directChoice:
			return e.gatewayBaseDial(ctx, network, address)
		case id != "" && network == "tcp":
			conn, err := exitupstream.DialTCP(ctx, e.gatewayBaseDial, proxy, address)
			if err == nil {
				e.directory.markVerified(id, proxy.RawURL, false)
			}
			return conn, err
		case id != "":
			conn, err := exitupstream.DialUDP(ctx, e.gatewayBaseDial, proxy, address)
			if err != nil {
				return nil, err
			}
			return &observedUDPConn{Conn: conn, observed: func() { e.directory.markVerified(id, proxy.RawURL, true) }}, nil
		}
	}
	if network == "udp" {
		return e.dialGatewayUDP(ctx, network, address)
	}
	return e.dialGatewayTCP(ctx, network, address)
}

func (e *Engine) dialChoiceTCP(ctx context.Context, src, dst netip.AddrPort) (net.Conn, error) {
	return e.dialChoiceFlow(ctx, "tcp", src, dst)
}
func (e *Engine) dialChoiceUDP(ctx context.Context, src, dst netip.AddrPort) (net.Conn, error) {
	return e.dialChoiceFlow(ctx, "udp", src, dst)
}

func (e *Engine) resetChoiceFlows(key string) {
	e.mu.RLock()
	var ips []netip.Addr
	var peer types.PublicKey
	for ip, pr := range e.peersByIP {
		if pr.nodeKey.String() == key {
			ips = append(ips, ip)
			peer = pr.nodeKey
		}
	}
	e.mu.RUnlock()
	if len(ips) == 0 {
		return
	}
	if e.gateway != nil {
		e.gateway.ResetMatchingFlows(func(src, dst netip.Addr) bool {
			return slices.Contains(ips, src) && !e.isApprovedSubnetAddress(netip.AddrPortFrom(dst, 0).String())
		})
	}
	if e.exitStream != nil {
		e.exitStream.ResetServerFlows(peer, func(dst netip.Addr) bool { return !e.isApprovedSubnetAddress(netip.AddrPortFrom(dst, 0).String()) })
	}
}

func (d *exitDirectory) markVerified(id, url string, udp bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	pool := d.static
	if strings.HasPrefix(id, "feed:") {
		pool = d.feed
	}
	item, ok := pool[id]
	if !ok || item.proxy.RawURL != url {
		return
	}
	if udp {
		item.choice.UDPVerified = true
	} else {
		item.choice.TCPVerified = true
	}
	pool[id] = item
}

// A successful UDP ASSOCIATE alone does not prove the upstream relays replies.
type observedUDPConn struct {
	net.Conn
	once     sync.Once
	observed func()
}

func (c *observedUDPConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err == nil {
		c.once.Do(c.observed)
	}
	return n, err
}
