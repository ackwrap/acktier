package engine

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/pkg/types"
)

// 0xa4 is an inner AEAD data-frame marker distinct from IP, DNS, control
// streams and exit TCP streams. Bound every page before sealing it.
const choiceMarker byte = 0xa4
const choiceFrameLimit = 1024

type choiceMessage struct {
	After    string             `json:"after,omitempty"`
	Set      *string            `json:"set,omitempty"`
	Expected string             `json:"expected,omitempty"`
	Revision uint64             `json:"revision,omitempty"`
	Page     *types.ExitChoices `json:"page,omitempty"`
	More     bool               `json:"more,omitempty"`
	Error    string             `json:"error,omitempty"`
}
type choiceWait struct {
	peer   types.PublicKey
	result chan choiceMessage
}

func isChoiceFrame(raw []byte) bool {
	return len(raw) >= 10 && raw[0] == choiceMarker && (raw[1] == 'q' || raw[1] == 'r')
}
func choiceFrame(kind byte, id uint64, msg choiceMessage) []byte {
	b := make([]byte, 10)
	b[0], b[1] = choiceMarker, kind
	binary.BigEndian.PutUint64(b[2:], id)
	data, _ := json.Marshal(msg)
	return append(b, data...)
}

func (e *Engine) choiceAllowed(pr *peerRuntime, server bool) bool {
	e.mu.RLock()
	if pr == nil || !e.isRunning() || e.peersByKey[pr.nodeKey] != pr {
		e.mu.RUnlock()
		return false
	}
	pr.mu.RLock()
	client, exit := e.netMap.Self, pr.meta
	pr.mu.RUnlock()
	e.mu.RUnlock()
	if server {
		client, exit = exit, client
	}
	approved, internet, _ := e.pktFilter.AllowsExitAccess(client, exit)
	return approved && internet
}

func (e *Engine) handleChoiceFrame(pr *peerRuntime, raw []byte, route returnRoute) bool {
	if !isChoiceFrame(raw) {
		return false
	}
	if len(raw) > choiceFrameLimit {
		return true
	}
	var msg choiceMessage
	if err := json.Unmarshal(raw[10:], &msg); err != nil {
		return true
	}
	id := binary.BigEndian.Uint64(raw[2:10])
	if raw[1] == 'r' {
		if v, ok := e.directory.wait.Load(id); ok {
			w := v.(*choiceWait)
			if w.peer == pr.nodeKey {
				select {
				case w.result <- msg:
				default:
				}
			}
		}
		return true
	}
	if !e.choiceAllowed(pr, true) {
		return true
	}
	select {
	case e.directory.workers <- struct{}{}:
	default:
		return true
	}
	go func() {
		defer func() { <-e.directory.workers }()
		if !e.choiceAllowed(pr, true) {
			return
		}
		resp := e.serveChoice(pr.nodeKey, msg)
		if e.choiceAllowed(pr, true) {
			e.encryptAndDispatchToPeer(pr, choiceFrame('r', id, resp), route)
		}
	}()
	return true
}

func (e *Engine) serveChoice(peer types.PublicKey, req choiceMessage) choiceMessage {
	d := &e.directory
	key := peer.String()
	if req.Set != nil {
		d.edit.Lock()
		defer d.edit.Unlock()
		id := *req.Set
		d.mu.Lock()
		current := d.selected[key]
		_, ok := d.lookupLocked(id)
		if id != "" && !ok {
			d.mu.Unlock()
			return choiceMessage{Error: errChoiceUnavailable.Error()}
		}
		if current != id && (current != req.Expected || req.Revision != d.revisionLocked(key)) {
			d.mu.Unlock()
			return choiceMessage{Error: "selection changed; refresh and retry"}
		}
		if current != id {
			err := e.stateMgr.Update(func(s *state.ConfigState) {
				if s.ExitChoices == nil {
					s.ExitChoices = map[string]string{}
				}
				if id == "" {
					delete(s.ExitChoices, key)
				} else {
					s.ExitChoices[key] = id
				}
			})
			if err != nil {
				d.mu.Unlock()
				return choiceMessage{Error: "could not persist exit selection"}
			}
			if d.selected == nil {
				d.selected = map[string]string{}
			}
			if id == "" {
				delete(d.selected, key)
			} else {
				d.selected[key] = id
			}
			d.userspace.Store(d.cfg.Enabled || len(d.selected) > 0)
			d.revisions[key] = cryptoRandUint64()
		}
		d.mu.Unlock()
		if current != id {
			e.resetChoiceFlows(key)
			if !d.userspace.Load() {
				e.syncKernelGatewayForExitUpstream()
			}
		}
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	page := types.ExitChoices{Enabled: d.cfg.Enabled, Selected: d.selected[key], Choices: []types.ExitChoice{}}
	resp := choiceMessage{Page: &page, Revision: d.revisionLocked(key)}
	if !d.cfg.Enabled || req.Set != nil {
		return resp
	}
	var entries []types.ExitChoice
	for _, pool := range []map[string]publishedExit{d.static, d.feed} {
		for id, p := range pool {
			if id > req.After {
				entries = append(entries, p.choice)
			}
		}
	}
	slices.SortFunc(entries, func(a, b types.ExitChoice) int { return strings.Compare(a.ID, b.ID) })
	for _, p := range entries {
		page.Choices = append(page.Choices, p)
		if len(choiceFrame('r', 0, resp)) > choiceFrameLimit-16 {
			page.Choices = page.Choices[:len(page.Choices)-1]
			resp.More = true
			break
		}
	}
	return resp
}

func (d *exitDirectory) revisionLocked(key string) uint64 {
	if v, ok := d.revisions[key]; ok {
		return v
	}
	return d.initialRevision
}

func (e *Engine) choiceRequest(ctx context.Context, peer types.PublicKey, msg choiceMessage) (choiceMessage, error) {
	pr := e.getPeerRuntime(peer)
	if !e.choiceAllowed(pr, false) {
		return choiceMessage{}, errors.New("exit not approved or Internet access not allowed")
	}
	id := cryptoRandUint64()
	w := &choiceWait{peer, make(chan choiceMessage, 1)}
	e.directory.wait.Store(id, w)
	defer e.directory.wait.Delete(id)
	frame := choiceFrame('q', id, msg)
	if len(frame) > choiceFrameLimit {
		return choiceMessage{}, errors.New("exit choice request too large")
	}
	timer := time.NewTicker(time.Second)
	defer timer.Stop()
	for {
		e.encryptAndDispatchToPeer(pr, frame, returnRoute{})
		select {
		case <-ctx.Done():
			return choiceMessage{}, ctx.Err()
		case <-e.closedCh:
			return choiceMessage{}, errors.New("node closed")
		case <-timer.C:
		case reply := <-w.result:
			if reply.Error != "" {
				return reply, errors.New(reply.Error)
			}
			if reply.Page == nil || !e.choiceAllowed(pr, false) {
				return reply, errors.New("invalid exit catalogue reply")
			}
			return reply, nil
		}
	}
}

func (e *Engine) InternetExits(ctx context.Context, target string) (types.ExitChoices, error) {
	e.mu.RLock()
	key := exitTargetKey(e.netMap, target)
	e.mu.RUnlock()
	var all types.ExitChoices
	after := ""
	for {
		resp, err := e.choiceRequest(ctx, key, choiceMessage{After: after})
		if err != nil {
			return types.ExitChoices{}, err
		}
		all.Enabled, all.Selected = resp.Page.Enabled, resp.Page.Selected
		for _, p := range resp.Page.Choices {
			if p.ID <= after || len(all.Choices) >= 2048 {
				return types.ExitChoices{}, errors.New("invalid or oversized exit catalogue")
			}
			after = p.ID
			all.Choices = append(all.Choices, p)
		}
		if !resp.More {
			return all, nil
		}
		if len(resp.Page.Choices) == 0 {
			return types.ExitChoices{}, errors.New("invalid empty catalogue page")
		}
	}
}

func (e *Engine) SelectInternetExit(ctx context.Context, target, expected, id string) error {
	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	st := e.stateMgr.Get()
	e.mu.RLock()
	key := exitTargetKey(e.netMap, target)
	e.mu.RUnlock()
	if key.IsZero() || key != st.ExitNodeKey || st.ExitNode == "" {
		return ErrExitChanged
	}
	before, err := e.choiceRequest(ctx, key, choiceMessage{})
	if err != nil {
		return err
	}
	if before.Page.Selected != expected {
		return errors.New("selection changed; refresh and retry")
	}
	resp, err := e.choiceRequest(ctx, key, choiceMessage{Expected: expected, Set: &id, Revision: before.Revision})
	if err != nil {
		return err
	}
	if resp.Page.Selected != id {
		return errors.New("exit did not confirm the selection")
	}
	e.cancelDNSQueries()
	return nil
}
