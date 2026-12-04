package mobilevpn

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/secfile"
	"github.com/ackwrap/acktier/pkg/client"
)

func (c *Controller) LoadTransportListeners() (client.TransportListeners, error) {
	var listeners client.TransportListeners
	err := owner.ReadJSON(filepath.Join(c.dir, "transport-listeners.json"), 4096, &listeners)
	if errors.Is(err, os.ErrNotExist) {
		return client.DefaultTransportListeners(), nil
	}
	if err != nil {
		return listeners, err
	}
	return listeners, listeners.Validate()
}

// SaveTransportListeners uses an independent file so a UI in another process
// can save while the platform VPN owns and updates the live node profile.
func (c *Controller) SaveTransportListeners(listeners client.TransportListeners) error {
	if err := listeners.Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(listeners)
	if err != nil {
		return err
	}
	return secfile.WritePrivate(filepath.Join(c.dir, "transport-listeners.json"), raw)
}
