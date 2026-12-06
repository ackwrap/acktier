package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/trustednode"
)

const (
	defaultTrustedDir = "./data/trusted-node"
	trustFile         = trustednode.TrustFile
	trustedPolicyFile = trustednode.PolicyFile
	publicationFile   = trustednode.PublicationFile
)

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
		fatalf("usage: acktierd trusted-node status|pair|connect|join-local|requests|request-reject|nodes|prepare-member|apply|renew|watch|key-create|key-list|key-revoke [flags]")
	}
	command := args[0]
	fs := flag.NewFlagSet("trusted-node "+command, flag.ExitOnError)
	dir := fs.String("dir", defaultTrustedDir, "Local trusted-node state directory")
	defaultServer := "http://127.0.0.1:8080"
	if command == "watch" {
		defaultServer = ""
	}
	server := fs.String("server", defaultServer, "Center control URL (watch prefers the saved pairing URL)")
	tlsCA := fs.String("tls-ca", os.Getenv("ACKTIER_TLS_CA"), "Optional TLS CA PEM file")
	envInsecure := strings.EqualFold(strings.TrimSpace(os.Getenv("ACKTIER_INSECURE_HTTP")), "true") || strings.TrimSpace(os.Getenv("ACKTIER_INSECURE_HTTP")) == "1"
	insecureHTTP := fs.Bool("insecure-http", envInsecure, "Allow plaintext HTTP to non-loopback center (lab testing only)")
	var policy, label, id *string
	var reusable *bool
	var hours *int
	var nodeState string
	var expectedVersion uint64
	ttl := trustednode.DefaultSignedTTL
	switch command {
	case "status", "pair", "connect", "requests", "nodes", "key-list", "prepare-member", "watch":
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
	case "request-reject":
		id = fs.String("node-key", "", "Pending device NodeKey to reject")
	default:
		fatalf("unknown trusted-node subcommand %q", command)
	}
	parseTrustedFlags(fs, args[1:])
	if *dir == "" {
		fatalf("trusted node requires a non-empty --dir")
	}
	if command == "watch" {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		trustednode.WatchRenewalWithOptions(ctx, filepath.Clean(*dir), *server, *tlsCA, *insecureHTTP)
		return
	}
	if err := executeTrustedNode(command, filepath.Clean(*dir), *server, *tlsCA, *insecureHTTP, ttl, policy, label, id, reusable, hours, nodeState, expectedVersion); err != nil {
		fatalf("trusted node %s: %v", command, err)
	}
}

func executeTrustedNode(command, dir, server, tlsCA string, insecureHTTP bool, ttl time.Duration, policy, label, id *string, reusable *bool, hours *int, nodeState string, expectedVersion uint64) error {
	if command == "status" {
		return printTrustedResult(trustednode.Inspect(dir))
	}
	if command == "pair" {
		if err := trustednode.Prepare(dir); err != nil {
			return err
		}
	}
	cc, signer, trust, err := trustednode.Client(dir, server, tlsCA)
	if err != nil {
		return err
	}
	cc.SetAllowInsecureHTTP(insecureHTTP)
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
		version, err := trustednode.Pair(ctx, cc, dir, code)
		if err != nil {
			return err
		}
		if err := trustednode.SaveConnection(dir, server); err != nil {
			return err
		}
		fmt.Printf("Trusted node paired; policy v%d is active. Provision devices with %s.\n", version, filepath.Join(dir, trustFile))
	case "connect":
		return trustednode.Connect(ctx, cc, dir, server)
	case "join-local":
		if strings.TrimSpace(nodeState) == "" {
			return errors.New("join-local requires a persistent --state")
		}
		if err := trustednode.JoinLocal(ctx, cc, dir, filepath.Clean(nodeState), server, tlsCA, true); err != nil {
			return err
		}
		fmt.Println("Local trusted node enrollment verified.")
	case "apply", "renew":
		path := filepath.Join(dir, trustedPolicyFile)
		if policy != nil && *policy != "" {
			path = *policy
		}
		version, err := trustednode.Publish(ctx, cc, dir, path, nil, ttl, command == "renew", expectedVersion)
		if err != nil {
			return err
		}
		fmt.Printf("Published signed policy v%d.\n", version)
	case "requests":
		return printTrustedResult(cc.OwnerJoinRequests(ctx))
	case "request-reject":
		if *id == "" {
			return errors.New("--node-key is required")
		}
		return cc.RejectOwnerJoinRequest(ctx, *id)
	case "nodes":
		return printTrustedResult(cc.Nodes(ctx))
	case "prepare-member":
		return printTrustedResult(trustednode.PrepareMember(ctx, cc, signer, trust, os.Stdin))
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
