// Package trustednode manages a local Ed25519 network owner signing directory
// across desktop and mobile clients.
package trustednode

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/secfile"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	SignerFile       = "signer.json"
	TrustFile        = "trust.json"
	PolicyFile       = "policy.json"
	PublicationFile  = "authorization.json"
	ConnectionFile   = "connection.json"
	DefaultSignedTTL = 7 * 24 * time.Hour
)

type LocalSigner struct {
	Seed           []byte        `json:"seed"`
	LastVersion    uint64        `json:"lastVersion"`
	Overlay        types.Overlay `json:"overlay,omitzero"`
	PairingPending bool          `json:"pairingPending,omitempty"`
}

type connectionMeta struct {
	CenterURL string `json:"centerUrl,omitempty"`
}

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

func Prepare(dir string) error {
	if err := secfile.EnsurePrivateDir(dir); err != nil {
		return err
	}
	lock, err := LockSigner(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	path := filepath.Join(dir, SignerFile)
	if err := secfile.CheckPrivateFile(path); errors.Is(err, os.ErrNotExist) {
		if _, err := os.Stat(filepath.Join(dir, TrustFile)); !errors.Is(err, os.ErrNotExist) {
			return errors.New("restore the original trusted node signer before pairing")
		}
		if err := generateSigner(dir, types.DefaultPrivateIPv4Pool, types.DefaultPrivateIPv4LastSubnet); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	var signer LocalSigner
	if err := owner.ReadJSON(path, 4096, &signer); err != nil {
		return err
	}
	if len(signer.Seed) != ed25519.SeedSize {
		return errors.New("invalid trusted node signing key")
	}
	if _, err := owner.LoadTrust(filepath.Join(dir, TrustFile)); errors.Is(err, os.ErrNotExist) {
		if err := writeOwnerFile(dir, TrustFile, SignerTrust(signer, 1)); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, PolicyFile)); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return writeOwnerFile(dir, PolicyFile, owner.Policy{
		Members: []owner.Member{},
		ACL:     types.ACLPolicy{ACLs: []types.ACLGrantEntry{}},
		DNS:     types.DNSConfig{EnableMagicDNS: true, MagicDNSSuffix: "ack.internal"},
		Overlay: signer.Overlay,
	})
}

func generateSigner(dir string, pool netip.Prefix, last netip.Addr) error {
	overlay, err := owner.NewOverlay(pool, last)
	if err != nil {
		return err
	}
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(LocalSigner{Seed: key.Seed(), Overlay: overlay})
	if err != nil {
		return err
	}
	return secfile.WriteNewPrivate(filepath.Join(dir, SignerFile), raw)
}

func SignerTrust(signer LocalSigner, minimumVersion uint64) owner.Trust {
	key := ed25519.NewKeyFromSeed(signer.Seed)
	trust := owner.NewTrust(key.Public().(ed25519.PublicKey), minimumVersion)
	trust.Overlay = signer.Overlay
	return trust
}

func LoadSigner(dir string) (LocalSigner, owner.Trust, error) {
	var signer LocalSigner
	path := filepath.Join(dir, SignerFile)
	if err := secfile.CheckPrivateFile(path); err != nil {
		return signer, owner.Trust{}, err
	}
	if err := owner.ReadJSON(path, 4096, &signer); err != nil {
		return signer, owner.Trust{}, err
	}
	trust, err := owner.LoadTrust(filepath.Join(dir, TrustFile))
	if err != nil {
		return signer, owner.Trust{}, err
	}
	if len(signer.Seed) != ed25519.SeedSize || SignerTrust(signer, 1).PublicKey != trust.PublicKey {
		return signer, owner.Trust{}, errors.New("signing key does not match the trusted node pin")
	}
	return signer, trust, nil
}

func Client(dir, server, tlsCA string) (*client.ControllerClient, LocalSigner, owner.Trust, error) {
	signer, trust, err := LoadSigner(dir)
	if err != nil {
		return nil, signer, trust, err
	}
	cc := client.NewTrustedNodeClient(server, trust.NetworkID(), ed25519.NewKeyFromSeed(signer.Seed), nil)
	if err := cc.ConfigureTLS(tlsCA); err != nil {
		return nil, signer, trust, err
	}
	return cc, signer, trust, nil
}

func SaveConnection(dir, centerURL string) error {
	trimmed := strings.TrimSpace(centerURL)
	if trimmed == "" {
		return nil
	}
	return writeOwnerFile(dir, ConnectionFile, connectionMeta{CenterURL: trimmed})
}

func Inspect(dir string) (Status, error) {
	clean := filepath.Clean(strings.TrimSpace(dir))
	if clean == "" || clean == "." && strings.TrimSpace(dir) == "" {
		return Status{}, nil
	}
	signer, trust, err := LoadSigner(clean)
	if errors.Is(err, os.ErrNotExist) {
		return Status{}, nil
	}
	if err != nil {
		return Status{}, err
	}
	_, authErr := os.Stat(filepath.Join(clean, PublicationFile))
	paired := authErr == nil || signer.LastVersion > 0
	if !paired || signer.PairingPending {
		return Status{}, nil
	}
	version := trust.MinimumVersion
	if version == 0 {
		version = signer.LastVersion
	}
	trustRaw, err := json.MarshalIndent(trust, "", "  ")
	if err != nil {
		return Status{}, err
	}
	out := Status{
		Paired:      true,
		Directory:   clean,
		Version:     version,
		VersionText: strconv.FormatUint(version, 10),
		NetworkID:   trust.NetworkID(),
		PublicKey:   trust.PublicKey,
		TrustJSON:   string(trustRaw) + "\n",
	}
	var conn connectionMeta
	if owner.ReadJSON(filepath.Join(clean, ConnectionFile), 4096, &conn) == nil {
		out.CenterURL = strings.TrimSpace(conn.CenterURL)
	}
	var env types.OwnerAuthorization
	if owner.ReadJSON(filepath.Join(clean, PublicationFile), owner.MaxEnvelope, &env) == nil {
		if verified, err := owner.Verify(trust, env); err == nil {
			out.ExpiresAt = verified.Snapshot.ExpiresAt.UTC().Format(time.RFC3339)
		}
	}
	if rawPol, err := os.ReadFile(filepath.Join(clean, PolicyFile)); err == nil && len(rawPol) <= owner.MaxPayload {
		var pol any
		if json.Unmarshal(rawPol, &pol) == nil {
			out.Policy = pol
		}
	}
	return out, nil
}

func Pair(ctx context.Context, cc *client.ControllerClient, dir, code string) (uint64, error) {
	lock, err := LockSigner(dir)
	if err != nil {
		return 0, err
	}
	defer lock.Close()
	signer, trust, err := LoadSigner(dir)
	if err != nil {
		return 0, err
	}
	// Recover a pairing that committed at the center before the reply arrived.
	if current, err := cc.GetOwnerAuthorization(ctx); err == nil {
		if v, err := owner.Verify(trust, *current); err == nil && v.Checkpoint.Version == signer.LastVersion {
			return confirmPairing(dir, signer, v.Checkpoint.Version)
		}
		return 0, errors.New("the center is already paired with a different authorization state")
	}
	if signer.LastVersion == 0 {
		signer.PairingPending = true
	}
	version, err := cc.PairTrustedNodeWithPolicy(ctx, code, trust, func(ch owner.AdminChallenge) (types.OwnerAuthorization, error) {
		path := filepath.Join(dir, PolicyFile)
		var source []byte
		if signer.PairingPending && (ch.STUNAddr != "" || ch.STUNAltAddr != "") {
			var policy owner.Policy
			if err := owner.ReadJSON(path, owner.MaxPayload, &policy); err != nil {
				return types.OwnerAuthorization{}, err
			}
			if policy.STUNAddr == "" && policy.STUNAltAddr == "" {
				policy.STUNAddr, policy.STUNAltAddr = ch.STUNAddr, ch.STUNAltAddr
				raw, err := json.Marshal(policy)
				if err != nil {
					return types.OwnerAuthorization{}, err
				}
				source = raw
			}
		}
		next, env, err := IssuePolicy(dir, signer, trust, path, source, DefaultSignedTTL, false)
		signer = next
		return env, err
	})
	if err != nil {
		return 0, err
	}
	return confirmPairing(dir, signer, version)
}

func confirmPairing(dir string, signer LocalSigner, version uint64) (uint64, error) {
	if version != signer.LastVersion {
		return 0, errors.New("the center returned an unexpected authorization version")
	}
	if err := writeOwnerFile(dir, TrustFile, SignerTrust(signer, version)); err != nil {
		return 0, err
	}
	if signer.PairingPending {
		signer.PairingPending = false
		if err := writeOwnerFile(dir, SignerFile, signer); err != nil {
			return 0, err
		}
	}
	return version, nil
}

// Connect verifies an existing binding, including a pairing whose response was lost.
func Connect(ctx context.Context, cc *client.ControllerClient, dir, server string) error {
	lock, err := LockSigner(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	signer, trust, err := LoadSigner(dir)
	if err != nil {
		return err
	}
	if signer.PairingPending {
		active, err := ReadActive(ctx, cc, trust, signer.LastVersion)
		if err != nil {
			return err
		}
		if _, err := confirmPairing(dir, signer, active.Checkpoint.Version); err != nil {
			return err
		}
	} else if _, err := cc.Nodes(ctx); err != nil {
		return err
	}
	return SaveConnection(dir, server)
}

func Publish(
	ctx context.Context,
	cc *client.ControllerClient,
	dir, path string,
	inlineSource []byte,
	ttl time.Duration,
	renew bool,
	expectedVersion uint64,
) (uint64, error) {
	lock, err := LockSigner(dir)
	if err != nil {
		return 0, err
	}
	defer lock.Close()
	signer, trust, err := LoadSigner(dir)
	if err != nil {
		return 0, err
	}
	if expectedVersion != 0 {
		active, err := ReadActive(ctx, cc, trust, signer.LastVersion)
		if err != nil {
			return 0, err
		}
		if active.Checkpoint.Version != expectedVersion {
			return 0, errors.New("active policy changed; reload the draft before publishing")
		}
	}
	next, env, err := IssuePolicy(dir, signer, trust, path, inlineSource, ttl, renew)
	if err != nil {
		return 0, err
	}
	return publishSnapshot(ctx, cc, dir, next, env)
}

func ReadActive(ctx context.Context, cc *client.ControllerClient, trust owner.Trust, lastVersion uint64) (*owner.Verified, error) {
	envelope, err := cc.GetOwnerAuthorization(ctx)
	if err != nil {
		return nil, err
	}
	active, err := owner.Verify(trust, *envelope)
	if err != nil {
		return nil, err
	}
	if active.Checkpoint.Version < trust.MinimumVersion || active.Checkpoint.Version > lastVersion {
		return nil, owner.ErrRollback
	}
	return active, nil
}

func publishSnapshot(ctx context.Context, cc *client.ControllerClient, dir string, next LocalSigner, env types.OwnerAuthorization) (uint64, error) {
	version, err := cc.PublishOwnerAuthorization(ctx, env)
	if err != nil {
		return 0, err
	}
	if version != next.LastVersion {
		return 0, errors.New("the center returned an unexpected authorization version")
	}
	return version, writeOwnerFile(dir, TrustFile, SignerTrust(next, version))
}

// IssuePolicy runs under the local signer lock. Reserve the version and save
// the signed envelope before handing it to any network caller.
func IssuePolicy(
	dir string,
	signer LocalSigner,
	trust owner.Trust,
	path string,
	inlineSource []byte,
	ttl time.Duration,
	renew bool,
) (LocalSigner, types.OwnerAuthorization, error) {
	version := signer.LastVersion + 1
	if version < trust.MinimumVersion || ttl <= 0 {
		return signer, types.OwnerAuthorization{}, errors.New("invalid authorization version or lifetime")
	}
	now := time.Now().UTC()
	expiry := now.Add(ttl)
	var snap owner.Snapshot
	if renew {
		var env types.OwnerAuthorization
		if err := owner.ReadJSON(filepath.Join(dir, PublicationFile), owner.MaxEnvelope, &env); err != nil {
			return signer, env, err
		}
		current, err := owner.Verify(trust, env)
		if err != nil || current.Checkpoint.Version != signer.LastVersion {
			return signer, env, errors.New("the latest local authorization is missing or invalid; apply a reviewed policy")
		}
		snap = current.Snapshot
		snap.Version, snap.ExpiresAt = version, expiry
	} else {
		var pol owner.Policy
		if err := decodePolicySource(path, inlineSource, &pol); err != nil {
			return signer, types.OwnerAuthorization{}, err
		}
		if pol.Overlay == (types.Overlay{}) {
			pol.Overlay = signer.Overlay
		}
		var err error
		snap, err = pol.Snapshot(version, expiry)
		if err != nil {
			return signer, types.OwnerAuthorization{}, err
		}
		if path == "-" || inlineSource != nil {
			if err := writeOwnerFile(dir, PolicyFile, pol); err != nil {
				return signer, types.OwnerAuthorization{}, err
			}
		}
	}
	return saveSnapshot(dir, signer, snap, now)
}

func saveSnapshot(dir string, signer LocalSigner, snap owner.Snapshot, now time.Time) (LocalSigner, types.OwnerAuthorization, error) {
	env, err := owner.Sign(snap, ed25519.NewKeyFromSeed(signer.Seed), now)
	if err != nil {
		return signer, env, err
	}
	signer.LastVersion, signer.Overlay = snap.Version, snap.Overlay
	if err := writeOwnerFile(dir, SignerFile, signer); err != nil {
		return signer, env, err
	}
	return signer, env, writeOwnerFile(dir, PublicationFile, env)
}

func decodePolicySource(path string, inlineSource []byte, policy *owner.Policy) error {
	if inlineSource != nil {
		if len(inlineSource) > owner.MaxPayload {
			return errors.New("policy exceeds the maximum size")
		}
		return owner.DecodeJSON(bytes.NewReader(inlineSource), policy)
	}
	if path != "-" {
		return owner.ReadJSON(path, owner.MaxPayload, policy)
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, owner.MaxPayload+1))
	if err != nil {
		return err
	}
	if len(raw) > owner.MaxPayload {
		return errors.New("policy exceeds the maximum size")
	}
	return owner.DecodeJSON(bytes.NewReader(raw), policy)
}

func writeOwnerFile(dir, name string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return secfile.WritePrivate(filepath.Join(dir, name), append(raw, '\n'))
}
