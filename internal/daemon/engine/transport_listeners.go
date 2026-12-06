package engine

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/ackwrap/acktier/pkg/types"
)

type listenerBackend struct {
	defaults types.TransportListeners
	active   types.TransportListeners
	save     bool
	live     bool
	bind     func(types.TransportListeners)
}

// SetListenerBackend is called at construction, before the node or LocalAPI
// can be used by other goroutines.
func (e *Engine) SetListenerBackend(defaults types.TransportListeners, save, live bool, bind func(types.TransportListeners)) {
	e.listeners = &listenerBackend{defaults: defaults, save: save, live: live || save, bind: bind}
	e.listeners.apply(e.desiredListeners())
}

func (b *listenerBackend) apply(settings types.TransportListeners) {
	b.bind(settings)
	b.active = settings
}

func (e *Engine) desiredListeners() types.TransportListeners {
	if e.listeners.save {
		if saved := e.stateMgr.Get().TransportListeners; saved != nil {
			return *saved
		}
	}
	return e.listeners.defaults
}

func (e *Engine) SavedTransportListeners() (types.TransportListeners, bool) {
	if e.listeners == nil || !e.listeners.live {
		return types.TransportListeners{}, false
	}
	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	return e.desiredListeners(), true
}

func (e *Engine) SaveTransportListeners(listeners types.TransportListeners) error {
	if e.listeners == nil || !e.listeners.save {
		return errors.New("the host owns the transport listener settings")
	}
	if err := listeners.Validate(); err != nil {
		return err
	}
	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	return e.stateMgr.SetTransportListeners(listeners)
}

// ApplyTransportListeners persists the listener addresses and immediately
// rebinds only the changed underlay transport sockets in-process without
// restarting acktierd or tearing down the TUN device and system exit routes.
func (e *Engine) ApplyTransportListeners(ctx context.Context, listeners types.TransportListeners) error {
	if e.listeners == nil || !e.listeners.live {
		return errors.New("the host owns the transport listener settings")
	}
	if err := listeners.Validate(); err != nil {
		return err
	}
	e.hostnameMu.Lock()
	defer e.hostnameMu.Unlock()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	e.sessionMu.Lock()
	select {
	case <-e.closedCh:
		e.sessionMu.Unlock()
		return net.ErrClosed
	default:
	}
	if err := ctx.Err(); err != nil {
		e.sessionMu.Unlock()
		return err
	}
	previous := e.listeners.active
	e.listeners.apply(listeners)
	var applyErr error
	if failures := e.hub.ListenErrors(); len(failures) > 0 {
		applyErr = fmt.Errorf("bind transport listeners: %v", failures)
	} else if e.listeners.save {
		applyErr = e.stateMgr.SetTransportListeners(listeners)
	} else {
		// The host persists these settings (e.g. UCI). Use them on the
		// next Up too, without creating a competing on-disk profile.
		e.listeners.defaults = listeners
	}
	if applyErr != nil {
		e.listeners.apply(previous)
		if failures := e.hub.ListenErrors(); len(failures) > 0 {
			applyErr = errors.Join(applyErr, fmt.Errorf("restore transport listeners: %v", failures))
		}
		e.sessionMu.Unlock()
		e.restartEndpointDiscovery()
		return applyErr
	}
	req, session, err := e.metadataRegisterRequestLocked(ctx)
	e.sessionMu.Unlock()

	e.restartEndpointDiscovery()
	if err != nil || req == nil {
		return err
	}
	return e.submitMetadataRegister(ctx, cancel, session, req)
}

func (e *Engine) applyListenersForUp(epoch uint64, override *types.TransportListeners) error {
	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	select {
	case <-e.closedCh:
		return net.ErrClosed
	default:
	}
	if e.sessionEpoch != epoch {
		return errors.New("node registration superseded by another session change")
	}
	if override != nil {
		if err := override.Validate(); err != nil {
			return err
		}
	}
	if e.listeners == nil || e.isRunning() {
		return nil
	}
	if override != nil {
		e.listeners.apply(*override)
	} else {
		e.listeners.apply(e.desiredListeners())
	}
	return nil
}
