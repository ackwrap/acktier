package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/secfile"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	defaultTrustedDir = "./data/trusted-node"
	signerFile        = "signer.json"
	trustFile         = "trust.json"
	trustedPolicyFile = "policy.json"
	publicationFile   = "authorization.json"
	defaultSignedTTL  = 7 * 24 * time.Hour
)

type localSigner struct {
	Seed        []byte        `json:"seed"`
	LastVersion uint64        `json:"lastVersion"`
	Overlay     types.Overlay `json:"overlay,omitzero"`
}

func runNodeKey(args []string) {
	fs := flag.NewFlagSet("node-key", flag.ExitOnError)
	path := fs.String("state", "./data/acktierd-state.json", "The local daemon's persistent state path")
	parseTrustedFlags(fs, args)
	if *path == "" {
		fatalf("node-key requires a persistent --state")
	}
	st, err := state.LoadOrCreate(*path)
	if err != nil {
		fatalf("load node identity: %v", err)
	}
	fmt.Println(st.Get().NodeKey.Public().String())
}

func runTrustedNode(args []string) {
	if len(args) == 0 {
		fatalf("usage: acktierd trusted-node pair|join-local|requests|nodes|prepare-member|apply|renew|key-create|key-list|key-revoke [flags]")
	}
	command := args[0]
	fs := flag.NewFlagSet("trusted-node "+command, flag.ExitOnError)
	dir := fs.String("dir", defaultTrustedDir, "Local trusted-node state directory")
	server := fs.String("server", "http://127.0.0.1:8080", "Center control URL")
	tlsCA := fs.String("tls-ca", os.Getenv("ACKTIER_TLS_CA"), "Optional TLS CA PEM file")
	var policy, label, id *string
	var reusable *bool
	var hours *int
	var nodeState string
	var expectedVersion uint64
	ttl := defaultSignedTTL
	switch command {
	case "pair", "requests", "nodes", "key-list", "prepare-member":
	case "join-local":
		fs.StringVar(&nodeState, "state", "", "Persistent state of this device's local daemon")
	case "apply":
		policy = fs.String("policy", "", "Full local policy (defaults to policy.json in --dir; - reads stdin)")
		fs.DurationVar(&ttl, "valid-for", ttl, "Signed authorization lifetime")
		fs.Uint64Var(&expectedVersion, "if-version", 0, "Expected active policy version for this draft (0 disables the check)")
	case "renew":
		fs.DurationVar(&ttl, "valid-for", ttl, "Signed authorization lifetime")
	case "key-create":
		label = fs.String("label", "device", "Enrollment key label")
		reusable = fs.Bool("reusable", false, "Allow more than one device to use the key")
		hours = fs.Int("ttl-hours", 24, "Key lifetime in hours")
	case "key-revoke":
		id = fs.String("id", "", "Enrollment key ID")
	default:
		fatalf("unknown trusted-node subcommand %q", command)
	}
	parseTrustedFlags(fs, args[1:])
	if *dir == "" {
		fatalf("trusted node requires a non-empty --dir")
	}
	if err := executeTrustedNode(command, filepath.Clean(*dir), *server, *tlsCA, ttl, policy, label, id, reusable, hours, nodeState, expectedVersion); err != nil {
		fatalf("trusted node %s: %v", command, err)
	}
}

func executeTrustedNode(command, dir, server, tlsCA string, ttl time.Duration, policy, label, id *string, reusable *bool, hours *int, nodeState string, expectedVersion uint64) error {
	if command == "pair" {
		if err := prepareTrustedNode(dir); err != nil {
			return err
		}
	}
	signer, trust, err := loadTrustedSigner(dir)
	if err != nil {
		return err
	}
	cc := client.NewTrustedNodeClient(server, trust.NetworkID(), ed25519.NewKeyFromSeed(signer.Seed), nil)
	if err := cc.ConfigureTLS(tlsCA); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	switch command {
	case "pair":
		fmt.Fprint(os.Stderr, "Paste the one-time pairing code from the center console: ")
		code, err := bufio.NewReader(io.LimitReader(os.Stdin, 256)).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		code = strings.TrimSpace(code)
		if len(code) != 32 {
			return errors.New("invalid pairing code")
		}
		version, err := pairTrustedNode(ctx, cc, dir, code)
		if err != nil {
			return err
		}
		fmt.Printf("Trusted node paired; policy v%d is active. Provision devices with %s.\n", version, filepath.Join(dir, trustFile))
	case "join-local":
		if strings.TrimSpace(nodeState) == "" {
			return errors.New("join-local requires a persistent --state")
		}
		if err := joinTrustedLocalNode(ctx, cc, dir, filepath.Clean(nodeState), server, tlsCA); err != nil {
			return err
		}
		fmt.Println("Local trusted node enrollment verified.")
	case "apply", "renew":
		path := filepath.Join(dir, trustedPolicyFile)
		if policy != nil && *policy != "" {
			path = *policy
		}
		version, err := publishTrustedNode(ctx, cc, dir, path, ttl, command == "renew", expectedVersion)
		if err != nil {
			return err
		}
		fmt.Printf("Published signed policy v%d.\n", version)
	case "requests":
		return printTrustedResult(cc.OwnerJoinRequests(ctx))
	case "nodes":
		return printTrustedResult(cc.Nodes(ctx))
	case "prepare-member":
		return printTrustedResult(prepareTrustedMember(ctx, cc, signer, trust, os.Stdin))
	case "key-list":
		return printTrustedResult(cc.ListPreAuthKeys(ctx))
	case "key-create":
		return printTrustedResult(cc.CreateKey(ctx, *label, *reusable, *hours))
	case "key-revoke":
		if *id == "" {
			return errors.New("--id is required")
		}
		return cc.RevokeKey(ctx, *id)
	}
	return nil
}

func printTrustedResult[T any](value T, err error) error {
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(value)
}

func parseTrustedFlags(fs *flag.FlagSet, args []string) {
	_ = fs.Parse(args)
	if fs.NArg() != 0 {
		fatalf("unexpected arguments for %s", fs.Name())
	}
}

func prepareTrustedNode(dir string) error {
	if err := secfile.EnsurePrivateDir(dir); err != nil {
		return err
	}
	lock, err := lockTrustedSigner(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	path := filepath.Join(dir, signerFile)
	if err := secfile.CheckPrivateFile(path); errors.Is(err, os.ErrNotExist) {
		if _, err := os.Stat(filepath.Join(dir, trustFile)); !errors.Is(err, os.ErrNotExist) {
			return errors.New("restore the original trusted node signer before pairing")
		}
		if err := generateTrustedSigner(dir, types.DefaultPrivateIPv4Pool, types.DefaultPrivateIPv4LastSubnet); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	var signer localSigner
	if err := owner.ReadJSON(path, 4096, &signer); err != nil {
		return err
	}
	if len(signer.Seed) != ed25519.SeedSize {
		return errors.New("invalid trusted node signing key")
	}
	if _, err := owner.LoadTrust(filepath.Join(dir, trustFile)); errors.Is(err, os.ErrNotExist) {
		if err := writeOwnerFile(dir, trustFile, trustedNodeTrust(signer, 1)); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, trustedPolicyFile)); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return writeOwnerFile(dir, trustedPolicyFile, owner.Policy{
		Members: []owner.Member{},
		ACL:     types.ACLPolicy{ACLs: []types.ACLGrantEntry{}},
		DNS:     types.DNSConfig{EnableMagicDNS: true, MagicDNSSuffix: "ack.internal"},
		Overlay: signer.Overlay,
	})
}

func generateTrustedSigner(dir string, pool netip.Prefix, last netip.Addr) error {
	overlay, err := owner.NewOverlay(pool, last)
	if err != nil {
		return err
	}
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(localSigner{Seed: key.Seed(), Overlay: overlay})
	if err != nil {
		return err
	}
	return secfile.WriteNewPrivate(filepath.Join(dir, signerFile), raw)
}

func trustedNodeTrust(signer localSigner, minimumVersion uint64) owner.Trust {
	key := ed25519.NewKeyFromSeed(signer.Seed)
	trust := owner.NewTrust(key.Public().(ed25519.PublicKey), minimumVersion)
	trust.Overlay = signer.Overlay
	return trust
}

func loadTrustedSigner(dir string) (localSigner, owner.Trust, error) {
	var signer localSigner
	path := filepath.Join(dir, signerFile)
	if err := secfile.CheckPrivateFile(path); err != nil {
		return signer, owner.Trust{}, err
	}
	if err := owner.ReadJSON(path, 4096, &signer); err != nil {
		return signer, owner.Trust{}, err
	}
	trust, err := owner.LoadTrust(filepath.Join(dir, trustFile))
	if err != nil {
		return signer, owner.Trust{}, err
	}
	if len(signer.Seed) != ed25519.SeedSize || trustedNodeTrust(signer, 1).PublicKey != trust.PublicKey {
		return signer, owner.Trust{}, errors.New("signing key does not match the trusted node pin")
	}
	return signer, trust, nil
}

func pairTrustedNode(ctx context.Context, cc *client.ControllerClient, dir, code string) (uint64, error) {
	lock, err := lockTrustedSigner(dir)
	if err != nil {
		return 0, err
	}
	defer lock.Close()
	signer, trust, err := loadTrustedSigner(dir)
	if err != nil {
		return 0, err
	}
	// Recover a pairing that committed at the center before the reply arrived.
	if current, err := cc.GetOwnerAuthorization(ctx); err == nil {
		if v, err := owner.Verify(trust, *current); err == nil && v.Checkpoint.Version == signer.LastVersion {
			return v.Checkpoint.Version, writeOwnerFile(dir, trustFile, trustedNodeTrust(signer, v.Checkpoint.Version))
		}
		return 0, errors.New("the center is already paired with a different authorization state")
	}
	signer, env, err := issueTrustedPolicy(dir, signer, trust, filepath.Join(dir, trustedPolicyFile), defaultSignedTTL, false)
	if err != nil {
		return 0, err
	}
	version, err := cc.PairTrustedNode(ctx, code, trust, env)
	if err != nil {
		return 0, err
	}
	if version != signer.LastVersion {
		return 0, errors.New("the center returned an unexpected authorization version")
	}
	return version, writeOwnerFile(dir, trustFile, trustedNodeTrust(signer, version))
}

func publishTrustedNode(ctx context.Context, cc *client.ControllerClient, dir, path string, ttl time.Duration, renew bool, expectedVersion uint64) (uint64, error) {
	lock, err := lockTrustedSigner(dir)
	if err != nil {
		return 0, err
	}
	defer lock.Close()
	signer, trust, err := loadTrustedSigner(dir)
	if err != nil {
		return 0, err
	}
	if expectedVersion != 0 {
		active, err := readTrustedActive(ctx, cc, trust, signer.LastVersion)
		if err != nil {
			return 0, err
		}
		if active.Checkpoint.Version != expectedVersion {
			return 0, errors.New("active policy changed; reload the draft before publishing")
		}
	}
	next, env, err := issueTrustedPolicy(dir, signer, trust, path, ttl, renew)
	if err != nil {
		return 0, err
	}
	return publishTrustedSnapshot(ctx, cc, dir, next, env)
}

func readTrustedActive(ctx context.Context, cc *client.ControllerClient, trust owner.Trust, lastVersion uint64) (*owner.Verified, error) {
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

func publishTrustedSnapshot(ctx context.Context, cc *client.ControllerClient, dir string, next localSigner, env types.OwnerAuthorization) (uint64, error) {
	version, err := cc.PublishOwnerAuthorization(ctx, env)
	if err != nil {
		return 0, err
	}
	if version != next.LastVersion {
		return 0, errors.New("the center returned an unexpected authorization version")
	}
	return version, writeOwnerFile(dir, trustFile, trustedNodeTrust(next, version))
}

// issueTrustedPolicy runs under the local signer lock. Reserve the version and
// save the signed envelope before handing it to any network caller.
func issueTrustedPolicy(dir string, signer localSigner, trust owner.Trust, path string, ttl time.Duration, renew bool) (localSigner, types.OwnerAuthorization, error) {
	version := signer.LastVersion + 1
	if version < trust.MinimumVersion || ttl <= 0 {
		return signer, types.OwnerAuthorization{}, errors.New("invalid authorization version or lifetime")
	}
	now := time.Now().UTC()
	expiry := now.Add(ttl)
	var snap owner.Snapshot
	if renew {
		var env types.OwnerAuthorization
		if err := owner.ReadJSON(filepath.Join(dir, publicationFile), owner.MaxEnvelope, &env); err != nil {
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
		if err := readTrustedPolicy(path, &pol); err != nil {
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
		// An interactive application supplies its reviewed policy on stdin.
		// Keep that source for later editing and retries before publishing it.
		if path == "-" {
			if err := writeOwnerFile(dir, trustedPolicyFile, pol); err != nil {
				return signer, types.OwnerAuthorization{}, err
			}
		}
	}
	return saveTrustedSnapshot(dir, signer, snap, now)
}

func saveTrustedSnapshot(dir string, signer localSigner, snap owner.Snapshot, now time.Time) (localSigner, types.OwnerAuthorization, error) {
	env, err := owner.Sign(snap, ed25519.NewKeyFromSeed(signer.Seed), now)
	if err != nil {
		return signer, env, err
	}
	signer.LastVersion, signer.Overlay = snap.Version, snap.Overlay
	if err := writeOwnerFile(dir, signerFile, signer); err != nil {
		return signer, env, err
	}
	return signer, env, writeOwnerFile(dir, publicationFile, env)
}

func readTrustedPolicy(path string, policy *owner.Policy) error {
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
