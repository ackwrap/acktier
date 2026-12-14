// Package trustednode exports local Ed25519 owner signing, 32-character
// pairing, policy publishing, authorization renewal, and device enrollment
// helpers for external Go consumers such as ackrun.
package trustednode

import (
	"context"
	"io"
	"time"

	internaltn "github.com/ackwrap/acktier/internal/daemon/trustednode"
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	SignerFile       = internaltn.SignerFile
	TrustFile        = internaltn.TrustFile
	PolicyFile       = internaltn.PolicyFile
	PublicationFile  = internaltn.PublicationFile
	ConnectionFile   = internaltn.ConnectionFile
	DefaultSignedTTL = internaltn.DefaultSignedTTL
)

// Member is an entry in a trusted-node policy's members list.
type Member = owner.Member

// Status describes the local trusted-node signer state stored under a
// prepared signing directory.
type Status struct {
	Paired      bool   `json:"paired"`
	Directory   string `json:"directory,omitempty"`
	Version     uint64 `json:"version,omitempty"`
	VersionText string `json:"versionText,omitempty"`
	NetworkID   string `json:"networkId,omitempty"`
	PublicKey   string `json:"publicKey,omitempty"`
	CenterURL   string `json:"centerUrl,omitempty"`
	ExpiresAt   string `json:"expiresAt,omitempty"`
	TrustJSON   string `json:"trustJson,omitempty"`
	Policy      any    `json:"policy,omitempty"`
}

// Prepare ensures dir exists with owner-only permissions and initializes the
// signer, trust pin, and initial empty policy files when absent.
func Prepare(dir string) error {
	return internaltn.Prepare(dir)
}

// SaveConnection persists the control server URL used by automatic renewal.
func SaveConnection(dir, centerURL string) error {
	return internaltn.SaveConnection(dir, centerURL)
}

// Inspect returns the current trusted-node pairing and authorization status.
func Inspect(dir string) (Status, error) {
	st, err := internaltn.Inspect(dir)
	if err != nil {
		return Status{}, err
	}
	return Status{
		Paired:      st.Paired,
		Directory:   st.Directory,
		Version:     st.Version,
		VersionText: st.VersionText,
		NetworkID:   st.NetworkID,
		PublicKey:   st.PublicKey,
		CenterURL:   st.CenterURL,
		ExpiresAt:   st.ExpiresAt,
		TrustJSON:   st.TrustJSON,
		Policy:      st.Policy,
	}, nil
}

// NewClient constructs an authenticated controller client backed by the
// trusted-node Ed25519 key in dir.
func NewClient(dir, server, tlsCA string) (*client.ControllerClient, error) {
	cc, _, _, err := internaltn.Client(dir, server, tlsCA)
	return cc, err
}

// Pair binds the local signer in dir to the center using the 32-character
// one-time pairing code and publishes the initial signed policy.
func Pair(ctx context.Context, cc *client.ControllerClient, dir, code string) (uint64, error) {
	return internaltn.Pair(ctx, cc, dir, code)
}

// PairAndConnect prepares dir, creates a controller client, completes 32-char
// pairing against server, and persists the connection URL in one call.
func PairAndConnect(ctx context.Context, dir, server, code, tlsCA string) (uint64, error) {
	if err := Prepare(dir); err != nil {
		return 0, err
	}
	cc, err := NewClient(dir, server, tlsCA)
	if err != nil {
		return 0, err
	}
	defer cc.CloseIdleConnections()
	version, err := Pair(ctx, cc, dir, code)
	if err != nil {
		return 0, err
	}
	if err := SaveConnection(dir, server); err != nil {
		return version, err
	}
	return version, nil
}

// Connect verifies an existing pairing binding (recovering lost pairing replies)
// and updates the stored center URL.
func Connect(ctx context.Context, cc *client.ControllerClient, dir, server string) error {
	return internaltn.Connect(ctx, cc, dir, server)
}

// PrepareMember checks that nodeKey is still pending and allocates a member
// from the current policy JSON and active signed policy. The returned IPv6
// address is invalid when none is allocated. Preparation leaves the policy and
// request unchanged; append the member and call Publish after confirmation.
func PrepareMember(ctx context.Context, cc *client.ControllerClient, dir, nodeKey, name string, policyJSON []byte) (Member, error) {
	key, err := types.ParsePublicKey(nodeKey)
	if err != nil {
		return Member{}, err
	}
	return internaltn.PrepareMemberFromPolicy(ctx, cc, dir, key, name, policyJSON)
}

// Publish signs and publishes a policy file or inline JSON payload (or renews the
// active authorization when renew is true).
func Publish(
	ctx context.Context,
	cc *client.ControllerClient,
	dir, path string,
	inlineSource []byte,
	ttl time.Duration,
	renew bool,
	expectedVersion uint64,
) (uint64, error) {
	return internaltn.Publish(ctx, cc, dir, path, inlineSource, ttl, renew, expectedVersion)
}

// Renew refreshes and re-signs the currently active authorization snapshot.
func Renew(ctx context.Context, cc *client.ControllerClient, dir string, ttl time.Duration) (uint64, error) {
	if ttl <= 0 {
		ttl = DefaultSignedTTL
	}
	return internaltn.Publish(ctx, cc, dir, "", nil, ttl, true, 0)
}

// WatchRenewal periodically checks and renews the signed authorization before
// expiry until ctx is canceled.
func WatchRenewal(ctx context.Context, dir, fallbackURL, tlsCA string) {
	internaltn.WatchRenewal(ctx, dir, fallbackURL, tlsCA)
}

// JoinLocal enrolls this node's own daemon profile using the local trusted signer.
func JoinLocal(
	ctx context.Context,
	cc *client.ControllerClient,
	dir, statePath, server, tlsCA string,
	lockState bool,
) error {
	return internaltn.JoinLocal(ctx, cc, dir, statePath, server, tlsCA, lockState)
}

// LockSigner acquires the exclusive advisory lock for the signing directory.
func LockSigner(dir string) (io.Closer, error) {
	return internaltn.LockSigner(dir)
}

// LockExclusiveFile acquires an exclusive advisory lock on the given path.
func LockExclusiveFile(path string) (io.Closer, error) {
	return internaltn.LockExclusiveFile(path)
}

// RenameMember updates a member's DNS name in the local policy file and
// immediately signs and publishes a new authorization snapshot to the center.
func RenameMember(ctx context.Context, cc *client.ControllerClient, dir, nodeKey, newName string, ttl time.Duration) (uint64, error) {
	key, err := types.ParsePublicKey(nodeKey)
	if err != nil {
		return 0, err
	}
	return internaltn.RenameMember(ctx, cc, dir, key, newName, ttl)
}
