package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/ackwrap/acktier/internal/secfile"
	"github.com/ackwrap/acktier/pkg/client"
)

func runP2P(apiBase string, args []string) {
	if err := runP2PWithIO(apiBase, args, os.Stdout, os.Stderr, nil); err != nil {
		fatalf("%v", err)
	}
}

func runP2PWithIO(
	apiBase string,
	args []string,
	stdout, stderr io.Writer,
	newClient func(apiURL string) *client.DaemonClient,
) error {
	if newClient == nil {
		newClient = func(apiURL string) *client.DaemonClient {
			return client.NewDaemonClient(apiURL, nil)
		}
	}
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printP2PUsage(stdout)
		if len(args) == 0 {
			return errors.New("p2p subcommand is required")
		}
		return nil
	}

	sub := args[0]
	rest := args[1:]
	switch sub {
	case "init":
		return runP2PInit(apiBase, rest, stdout, stderr, newClient)
	case "invite":
		return runP2PInvite(apiBase, rest, stdout, stderr, newClient)
	case "join":
		return runP2PJoin(apiBase, rest, stdout, stderr, newClient)
	case "approve":
		return runP2PApproveOrRevoke(apiBase, "approve", rest, stdout, stderr, newClient)
	case "revoke":
		return runP2PApproveOrRevoke(apiBase, "revoke", rest, stdout, stderr, newClient)
	case "status":
		return runP2PStatus(apiBase, rest, stdout, stderr, newClient)
	case "recovery-export":
		return runP2PRecoveryExport(apiBase, rest, stdout, stderr, newClient)
	case "recovery-import":
		return runP2PRecoveryImport(apiBase, rest, stdout, stderr, newClient)
	default:
		printP2PUsage(stderr)
		return fmt.Errorf("unknown p2p subcommand %q", sub)
	}
}

func printP2PUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage:
  acktierd p2p init [--api <url>] [--hostname <name>] [--auto-ipv6] [--relays <url,...>] [--json]
  acktierd p2p invite [--api <url>] [--ttl 15m] [--auto-approve] [--json]
  acktierd p2p join [--api <url>] --invite <acktier-p2p://v1/...> [--hostname <name>] [--json]
  acktierd p2p approve [--api <url>] <node-key> [--json]
  acktierd p2p revoke [--api <url>] <node-key> [--json]
  acktierd p2p status [--api <url>] [--json]
  acktierd p2p recovery-export [--api <url>] --out <path> --passphrase <secret>
  acktierd p2p recovery-import [--api <url>] --in <path> --passphrase <secret> [--hostname <name>] [--auto-ipv6] [--relays <url,...>] [--min-version <n>] [--json]`)
}

func parseCSVList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func writeIndentedJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func writeP2PStatusSummary(w io.Writer, st *client.DecentralizedStatus) {
	if !st.Enabled {
		fmt.Fprintln(w, "Decentralized P2P mesh: disabled")
		return
	}
	role := "member"
	if st.IsAdmin {
		role = "admin"
	}
	fmt.Fprintf(w, "Decentralized P2P mesh: enabled (%s)\n", role)
	fmt.Fprintf(w, "  Network ID     : %s\n", st.NetworkID)
	fmt.Fprintf(w, "  Policy Version : v%d\n", st.PolicyVersion)
	if st.PendingApproval {
		fmt.Fprintln(w, "  Status         : awaiting admin approval")
	}
	if len(st.Relays) > 0 {
		fmt.Fprintf(w, "  Relays         : %s\n", strings.Join(st.Relays, ", "))
	}
	if st.IsAdmin && len(st.PendingJoins) > 0 {
		fmt.Fprintf(w, "\nPending Join Requests (%d):\n", len(st.PendingJoins))
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "NODE KEY\tHOSTNAME\tRECEIVED AT")
		for _, pj := range st.PendingJoins {
			fmt.Fprintf(tw, "%s\t%s\t%s\n", pj.NodeKey.String(), pj.Hostname, pj.ReceivedAt.Format(time.RFC3339))
		}
		_ = tw.Flush()
	}
}

func runP2PInit(apiBase string, args []string, stdout, stderr io.Writer, newClient func(string) *client.DaemonClient) error {
	fs := flag.NewFlagSet("p2p init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	apiFlag := fs.String("api", apiBase, "LocalAPI base URL")
	hostname := fs.String("hostname", "", "Desired node hostname")
	autoIPv6 := fs.Bool("auto-ipv6", false, "Automatically assign overlay IPv6 addresses to members")
	relaysCSV := fs.String("relays", "", "Optional comma-separated MQTT/WSS rendezvous relay URLs")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	dc := newClient(*apiFlag)
	st, err := dc.P2PInit(context.Background(), client.DecentralizedInitRequest{
		Hostname: *hostname,
		AutoIPv6: *autoIPv6,
		Relays:   parseCSVList(*relaysCSV),
	})
	if err != nil {
		return err
	}
	if *asJSON {
		return writeIndentedJSON(stdout, st)
	}
	writeP2PStatusSummary(stdout, st)
	return nil
}

func runP2PInvite(apiBase string, args []string, stdout, stderr io.Writer, newClient func(string) *client.DaemonClient) error {
	fs := flag.NewFlagSet("p2p invite", flag.ContinueOnError)
	fs.SetOutput(stderr)
	apiFlag := fs.String("api", apiBase, "LocalAPI base URL")
	ttl := fs.Duration("ttl", 15*time.Minute, "Invite validity duration (e.g. 15m, 1h)")
	autoApprove := fs.Bool("auto-approve", false, "Automatically approve the joining peer without manual confirmation")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	dc := newClient(*apiFlag)
	inv, err := dc.P2PInvite(context.Background(), *ttl, *autoApprove)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeIndentedJSON(stdout, inv)
	}
	fmt.Fprintf(stdout, "Invite URI   : %s\n", inv.URI)
	fmt.Fprintf(stdout, "Network ID   : %s\n", inv.NetworkID)
	fmt.Fprintf(stdout, "Auto-Approve : %v\n", inv.AutoApprove)
	fmt.Fprintf(stdout, "Expires At   : %s\n", inv.ExpiresAt.Format(time.RFC3339))
	return nil
}

func runP2PJoin(apiBase string, args []string, stdout, stderr io.Writer, newClient func(string) *client.DaemonClient) error {
	fs := flag.NewFlagSet("p2p join", flag.ContinueOnError)
	fs.SetOutput(stderr)
	apiFlag := fs.String("api", apiBase, "LocalAPI base URL")
	invite := fs.String("invite", "", "Invite URI (acktier-p2p://v1/...)")
	hostname := fs.String("hostname", "", "Desired node hostname")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*invite) == "" {
		return errors.New("--invite <acktier-p2p://v1/...> is required")
	}

	dc := newClient(*apiFlag)
	st, err := dc.P2PJoin(context.Background(), client.DecentralizedJoinRequest{
		Invite:   strings.TrimSpace(*invite),
		Hostname: *hostname,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		return writeIndentedJSON(stdout, st)
	}
	writeP2PStatusSummary(stdout, st)
	return nil
}

func splitSinglePositionalAndFlags(args []string, valueFlags map[string]bool) ([]string, string, error) {
	var flagArgs []string
	var positional string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "-") {
			flagArgs = append(flagArgs, arg)
			name := strings.TrimLeft(arg, "-")
			if !strings.Contains(name, "=") && valueFlags[name] && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		if positional != "" {
			return nil, "", fmt.Errorf("unexpected extra argument %q", arg)
		}
		positional = arg
	}
	return flagArgs, positional, nil
}

func runP2PApproveOrRevoke(apiBase, action string, args []string, stdout, stderr io.Writer, newClient func(string) *client.DaemonClient) error {
	flagArgs, nodeKey, err := splitSinglePositionalAndFlags(args, map[string]bool{"api": true})
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("p2p "+action, flag.ContinueOnError)
	fs.SetOutput(stderr)
	apiFlag := fs.String("api", apiBase, "LocalAPI base URL")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if nodeKey == "" && fs.NArg() == 1 {
		nodeKey = fs.Arg(0)
	}
	if strings.TrimSpace(nodeKey) == "" {
		return fmt.Errorf("usage: acktierd p2p %s [--api <url>] <node-key> [--json]", action)
	}

	dc := newClient(*apiFlag)
	var st *client.DecentralizedStatus
	if action == "approve" {
		st, err = dc.P2PApprove(context.Background(), strings.TrimSpace(nodeKey))
	} else {
		st, err = dc.P2PRevoke(context.Background(), strings.TrimSpace(nodeKey))
	}
	if err != nil {
		return err
	}
	if *asJSON {
		return writeIndentedJSON(stdout, st)
	}
	writeP2PStatusSummary(stdout, st)
	return nil
}

func runP2PStatus(apiBase string, args []string, stdout, stderr io.Writer, newClient func(string) *client.DaemonClient) error {
	fs := flag.NewFlagSet("p2p status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	apiFlag := fs.String("api", apiBase, "LocalAPI base URL")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	dc := newClient(*apiFlag)
	st, err := dc.P2PStatus(context.Background())
	if err != nil {
		return err
	}
	if *asJSON {
		return writeIndentedJSON(stdout, st)
	}
	writeP2PStatusSummary(stdout, st)
	return nil
}

func runP2PRecoveryExport(apiBase string, args []string, stdout, stderr io.Writer, newClient func(string) *client.DaemonClient) error {
	fs := flag.NewFlagSet("p2p recovery-export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	apiFlag := fs.String("api", apiBase, "LocalAPI base URL")
	outPath := fs.String("out", "", "Output path for encrypted owner-recovery.json")
	passphrase := fs.String("passphrase", "", "Passphrase used to encrypt the recovery bundle")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*outPath) == "" {
		return errors.New("--out <path> is required")
	}
	if *passphrase == "" {
		return errors.New("--passphrase <secret> is required")
	}

	dc := newClient(*apiFlag)
	blob, err := dc.P2PRecoveryExport(context.Background(), *passphrase)
	if err != nil {
		return err
	}
	if err := secfile.WritePrivate(*outPath, blob); err != nil {
		return fmt.Errorf("write recovery file: %w", err)
	}
	fmt.Fprintf(stdout, "Encrypted recovery bundle written to %s (owner-only permissions).\n", *outPath)
	return nil
}

func runP2PRecoveryImport(apiBase string, args []string, stdout, stderr io.Writer, newClient func(string) *client.DaemonClient) error {
	fs := flag.NewFlagSet("p2p recovery-import", flag.ContinueOnError)
	fs.SetOutput(stderr)
	apiFlag := fs.String("api", apiBase, "LocalAPI base URL")
	inPath := fs.String("in", "", "Input path to encrypted owner-recovery.json")
	passphrase := fs.String("passphrase", "", "Passphrase used to decrypt the recovery bundle")
	hostname := fs.String("hostname", "", "Optional desired node hostname")
	autoIPv6 := fs.Bool("auto-ipv6", false, "Enable automatic overlay IPv6 allocation")
	relaysCSV := fs.String("relays", "", "Optional comma-separated rendezvous relay URLs")
	minVersion := fs.Uint64("min-version", 0, "Optional minimum policy version floor (defaults to >= 2)")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*inPath) == "" {
		return errors.New("--in <path> is required")
	}
	if *passphrase == "" {
		return errors.New("--passphrase <secret> is required")
	}
	raw, err := os.ReadFile(*inPath)
	if err != nil {
		return fmt.Errorf("read recovery file: %w", err)
	}

	dc := newClient(*apiFlag)
	st, err := dc.P2PRecoveryImport(context.Background(), client.DecentralizedRecoveryImportRequest{
		Recovery:   raw,
		Passphrase: *passphrase,
		Hostname:   *hostname,
		AutoIPv6:   *autoIPv6,
		Relays:     parseCSVList(*relaysCSV),
		MinVersion: *minVersion,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		return writeIndentedJSON(stdout, st)
	}
	writeP2PStatusSummary(stdout, st)
	return nil
}
