// Package enrollment registers a node before any system tunnel or listeners
// are started. The caller serializes access to the node's state file.
package enrollment

import (
	"context"
	"encoding/json"
	"errors"
	"os"

	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

var ErrRequired = errors.New("join an AckTier center before starting this daemon")

type Saved struct {
	Ready         bool   `json:"ready"`
	Pending       bool   `json:"pending,omitempty"`
	ServerURL     string `json:"serverUrl,omitempty"`
	NodeKeyString string `json:"nodeKey,omitempty"`
	Hostname      string `json:"hostname,omitempty"`

	NodeKey    types.PublicKey  `json:"-"`
	MachineKey types.PublicKey  `json:"-"`
	Owner      state.OwnerState `json:"-"`
}

func Read(path string) (Saved, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Saved{}, nil
	}
	if err != nil {
		return Saved{}, err
	}
	return Decode(raw)
}

func Decode(raw []byte) (Saved, error) {
	var st state.ConfigState
	if err := json.Unmarshal(raw, &st); err != nil {
		return Saved{}, err
	}
	saved := Saved{
		ServerURL: st.ServerURL,
		Hostname:  st.Hostname,
	}
	if !st.NodeKey.IsZero() {
		saved.NodeKey = st.NodeKey.Public()
		saved.NodeKeyString = saved.NodeKey.String()
	}
	if st.NodeKey.IsZero() || st.MachineKey.IsZero() {
		return saved, nil
	}
	origin := state.NormalizeServerOrigin(st.ServerURL)
	if origin == "" || (st.NodeTokens[origin] == "" && st.LegacyNodeToken == "") {
		return saved, nil
	}
	saved.MachineKey = st.MachineKey.Public()
	if st.Owner == nil {
		saved.Pending = st.PendingOwnerNetworkID != "" && st.NodeTokens[origin] != ""
		return saved, nil
	}
	if st.Owner.Trust.Validate() != nil || st.Owner.Checkpoint.Validate() != nil {
		return saved, nil
	}
	saved.Pending = st.Owner.Excluded || st.Owner.Checkpoint.Version == 0
	saved.Ready = st.WantRunning && !saved.Pending &&
		st.Owner.Checkpoint.Version >= st.Owner.Trust.MinimumVersion
	saved.Owner = *st.Owner
	return saved, nil
}

func Register(ctx context.Context, path, tlsCA string, request client.UpOptions) error {
	node, err := client.NewNode(client.NodeConfig{
		StatePath:              path,
		TUNMode:                client.TUNMemory,
		TLSCAFile:              tlsCA,
		DisableUDP:             true,
		RequireOwner:           true,
		DeferOwnerCheckUntilUp: true,
	})
	if err != nil {
		return err
	}
	request.AllowInsecureHTTP = false
	_, err = node.Up(ctx, request)
	return errors.Join(err, node.Close())
}
