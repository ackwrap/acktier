package engine

import (
	"errors"
	"net"

	"github.com/ackwrap/acktier/pkg/types"
)

type listenerBackend struct {
	defaults types.TransportListeners
	save     bool
	bind     func(types.TransportListeners)
}

// SetListenerBackend is called at construction, before the node or LocalAPI
// can be used by other goroutines.
func (e *Engine) SetListenerBackend(defaults types.TransportListeners, save bool, bind func(types.TransportListeners)) {
	e.listeners = &listenerBackend{defaults: defaults, save: save, bind: bind}
	bind(e.desiredListeners())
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
	if e.listeners == nil || !e.listeners.save {
		return types.TransportListeners{}, false
	}
	return e.desiredListeners(), true
}

func (e *Engine) SaveTransportListeners(listeners types.TransportListeners) error {
	if e.listeners == nil || !e.listeners.save {
		return errors.New("the host owns the transport listener settings")
	}
	if err := listeners.Validate(); err != nil {
		return err
	}
	return e.stateMgr.SetTransportListeners(listeners)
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
		e.listeners.bind(*override)
	} else {
		e.listeners.bind(e.desiredListeners())
	}
	return nil
}
