package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/ackwrap/acktier/pkg/client"
)

const defaultExitUpstreamDNS = "1.1.1.1:53,8.8.8.8:53"

func buildDaemonExitUpstreamConfig(opts *daemonFlags) *client.ExitUpstreamConfig {
	proxies := parseCSVList(opts.exitUpstream)
	sub2 := strings.TrimSpace(opts.sub2ProxyURL)
	if len(proxies) == 0 && sub2 == "" {
		return nil
	}
	mode := strings.TrimSpace(opts.exitUpstreamMode)
	if mode == "" {
		mode = "random"
	}
	return &client.ExitUpstreamConfig{
		Proxies:      proxies,
		Sub2ProxyURL: sub2,
		Mode:         mode,
		DNSServers:   parseCSVList(opts.exitUpstreamDNS),
	}
}

func runExitUpstream(apiBase string, args []string) {
	if err := runExitUpstreamTo(os.Stdout, apiBase, args); err != nil {
		fatalf("%v", err)
	}
}

func runExitUpstreamTo(w io.Writer, apiBase string, args []string) error {
	sub := "status"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = strings.ToLower(strings.TrimSpace(args[0]))
		rest = args[1:]
	}

	switch sub {
	case "list", "select", "publish":
		return runInternetExit(w, apiBase, args)
	case "status":
		fs := flag.NewFlagSet("exit-upstream status", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		apiFlag := fs.String("api", apiBase, "LocalAPI base URL")
		asJSON := fs.Bool("json", false, "Output raw JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return errors.New("usage: acktierd exit-upstream [status] [--api <url>] [--json]")
		}
		dc := client.NewDaemonClient(*apiFlag, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		st, err := dc.ExitUpstreamStatus(ctx)
		if err != nil {
			return err
		}
		return renderExitUpstreamStatus(w, st, *asJSON)

	case "set":
		fs := flag.NewFlagSet("exit-upstream set", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		apiFlag := fs.String("api", apiBase, "LocalAPI base URL")
		socks5CSV := fs.String("socks5", "", "Comma-separated socks5://[user:pass@]host:port proxy URLs")
		sub2proxy := fs.String("sub2proxy", "", "sub2proxy HTTP Feed URL (e.g. http://127.0.0.1:38470 or auto)")
		mode := fs.String("mode", "random", "Selection mode: random | per-flow")
		dnsCSV := fs.String("dns", "", "Comma-separated DNS servers over SOCKS5 (e.g. 1.1.1.1:53,8.8.8.8:53)")
		asJSON := fs.Bool("json", false, "Output raw JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return errors.New("usage: acktierd exit-upstream set [--api <url>] [--socks5 <url,...>] [--sub2proxy <url>] [--mode random|per-flow] [--dns <ip:port,...>] [--json]")
		}
		proxies := parseCSVList(*socks5CSV)
		sub2 := strings.TrimSpace(*sub2proxy)
		if len(proxies) == 0 && sub2 == "" {
			return errors.New("at least one of --socks5 or --sub2proxy is required (use 'acktierd exit-upstream clear' to disable)")
		}
		dc := client.NewDaemonClient(*apiFlag, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		st, err := dc.SetExitUpstream(ctx, client.ExitUpstreamConfig{
			Proxies:      proxies,
			Sub2ProxyURL: sub2,
			Mode:         strings.TrimSpace(*mode),
			DNSServers:   parseCSVList(*dnsCSV),
		})
		if err != nil {
			return err
		}
		return renderExitUpstreamStatus(w, st, *asJSON)

	case "rotate":
		fs := flag.NewFlagSet("exit-upstream rotate", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		apiFlag := fs.String("api", apiBase, "LocalAPI base URL")
		asJSON := fs.Bool("json", false, "Output raw JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return errors.New("usage: acktierd exit-upstream rotate [--api <url>] [--json]")
		}
		dc := client.NewDaemonClient(*apiFlag, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		st, err := dc.RotateExitUpstream(ctx)
		if err != nil {
			return err
		}
		return renderExitUpstreamStatus(w, st, *asJSON)

	case "clear":
		fs := flag.NewFlagSet("exit-upstream clear", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		apiFlag := fs.String("api", apiBase, "LocalAPI base URL")
		asJSON := fs.Bool("json", false, "Output raw JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return errors.New("usage: acktierd exit-upstream clear [--api <url>] [--json]")
		}
		dc := client.NewDaemonClient(*apiFlag, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		st, err := dc.SetExitUpstream(ctx, client.ExitUpstreamConfig{})
		if err != nil {
			return err
		}
		return renderExitUpstreamStatus(w, st, *asJSON)

	default:
		return fmt.Errorf("unknown exit-upstream action %q (expected status, set, rotate, clear, publish, list, or select)", sub)
	}
}

func renderExitUpstreamStatus(w io.Writer, st *client.ExitUpstreamStatus, asJSON bool) error {
	if asJSON {
		return writeIndentedJSON(w, st)
	}
	writeExitUpstreamStatus(w, st)
	return nil
}

func writeExitUpstreamStatus(w io.Writer, st *client.ExitUpstreamStatus) {
	if st == nil || !st.Enabled {
		fmt.Fprintln(w, "Exit upstream: disabled")
		return
	}
	fmt.Fprintf(w, "Exit upstream: enabled (%s)\n", st.Mode)
	if st.ActiveProxy != "" {
		active := st.ActiveProxy
		if st.ActiveNodeName != "" {
			active = fmt.Sprintf("%s (%s)", active, st.ActiveNodeName)
		}
		fmt.Fprintf(w, "  Active     : %s\n", active)
	}
	if st.Mode == "per-flow" {
		fmt.Fprintln(w, "  Exit IP    : assigned per connection (no fixed IP)")
	} else if st.ActiveExitIP != "" || st.ActiveCountry != "" {
		meta := strings.TrimSpace(strings.Join([]string{st.ActiveExitIP, st.ActiveCountry}, " "))
		fmt.Fprintf(w, "  Feed-reported exit IP: %s\n", meta)
	}
	if st.PoolSize == 0 {
		fmt.Fprintln(w, "  Waiting for a proxy; public exit traffic is blocked.")
	}
	fmt.Fprintf(w, "  Pool size  : %d\n", st.PoolSize)
	if len(st.Proxies) > 0 {
		fmt.Fprintf(w, "  Proxies    : %s\n", strings.Join(st.Proxies, ", "))
	}
	if st.Sub2ProxyURL != "" {
		fmt.Fprintf(w, "  sub2proxy  : %s\n", st.Sub2ProxyURL)
	}
	if len(st.DNSServers) > 0 {
		fmt.Fprintf(w, "  DNS        : %s\n", strings.Join(st.DNSServers, ", "))
	}
	if !st.LastRefresh.IsZero() {
		fmt.Fprintf(w, "  Refreshed  : %s\n", st.LastRefresh.Format(time.RFC3339))
	}
	if st.LastError != "" {
		fmt.Fprintf(w, "  Last error : %s\n", st.LastError)
	}
}

func formatExitUpstreamSummary(st *client.ExitUpstreamStatus) string {
	if st == nil || !st.Enabled {
		return ""
	}
	mode := st.Mode
	if mode == "" {
		mode = "random"
	}
	parts := []string{mode}
	if st.ActiveProxy != "" {
		active := "active=" + st.ActiveProxy
		if st.ActiveNodeName != "" {
			active += fmt.Sprintf(" (%s)", st.ActiveNodeName)
		}
		parts = append(parts, active)
	}
	parts = append(parts, fmt.Sprintf("pool=%d", st.PoolSize))
	if st.Sub2ProxyURL != "" {
		parts = append(parts, "sub2proxy="+st.Sub2ProxyURL)
	}
	if st.LastError != "" {
		parts = append(parts, "error="+st.LastError)
	}
	return "Exit upstream: " + strings.Join(parts, " | ")
}
