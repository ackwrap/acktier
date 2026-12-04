package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/ackwrap/acktier/internal/daemon/localapi"
	"github.com/ackwrap/acktier/internal/daemon/service"
)

func runServiceCmd(args []string) {
	if len(args) == 0 {
		printServiceUsage()
		os.Exit(1)
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]

	switch sub {
	case "install":
		fs := flag.NewFlagSet("service install", flag.ExitOnError)
		statePath := fs.String("state", service.DefaultServiceStatePath(), "System-wide persistent node state path")
		ipcAddr := fs.String("ipc", localapi.DefaultIPCAddr(), "Kernel IPC endpoint (Named Pipe on Windows, Unix socket on Linux/macOS)")
		serverURL := fs.String("server", "", "Optional Control Server URL for automatic mesh connection on boot")
		authKey := fs.String("auth-key", "", "Optional PreAuthKey for unattended registration")
		ownerTrust := fs.String("owner-trust", "", "Optional owner trust.json path")
		trustedDir := fs.String("trusted-dir", "auto", "Signing directory (auto: next to daemon state; empty: disabled)")
		tunMode := fs.String("tun", "auto", "TUN device mode: auto | os | memory")
		requireJoined := fs.Bool("require-joined", false, "Require verified center enrollment before installing and starting")
		importEnrollment := fs.String("import-enrollment", "", "Use enrolled node state to initialize an absent system profile")
		_ = fs.Parse(rest)

		var extra []string
		if *importEnrollment != "" {
			if !service.HasAdministratorAccess() {
				fatalf("administrator privileges are required to initialize system enrollment")
			}
			if err := importSavedEnrollment(*importEnrollment, *statePath); err != nil {
				failEnrollment(fmt.Errorf("initialize system enrollment: %w", err))
			}
			*requireJoined = true
		}
		if *requireJoined {
			if err := requireSavedEnrollment(*statePath); err != nil {
				failEnrollment(err)
			}
		}
		if *tunMode != "" && *tunMode != "auto" {
			extra = append(extra, "-tun", *tunMode)
		}
		if *serverURL != "" {
			extra = append(extra, "-server", *serverURL)
		}
		if *authKey != "" {
			extra = append(extra, "-auth-key", *authKey)
		}
		if *ownerTrust != "" {
			extra = append(extra, "-owner-trust", *ownerTrust)
		}
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "trusted-dir" {
				extra = append(extra, "-trusted-dir="+*trustedDir)
			}
		})
		extra = append(extra, fs.Args()...)
		if *requireJoined {
			extra = append(extra, "-require-joined")
		}

		if err := service.Install(service.InstallOptions{
			StatePath: *statePath,
			IPCAddr:   *ipcAddr,
			ExtraArgs: extra,
		}); err != nil {
			fatalf("%v", err)
		}
		st, _ := service.QueryStatus()
		fmt.Printf("Installed and started %s (%s)\n  IPC Endpoint : %s\n  State File   : %s\n",
			st.ServiceName, st.Backend, *ipcAddr, *statePath)

	case "uninstall", "remove":
		if err := service.Uninstall(); err != nil {
			fatalf("%v", err)
		}
		fmt.Println("AckTier OS service uninstalled.")

	case "join":
		joinInstalledService(rest)

	case "start":
		checkServiceEnrollment("start", rest)
		if err := service.Start(); err != nil {
			fatalf("%v", err)
		}
		fmt.Println("AckTier OS service started.")

	case "stop":
		if err := service.Stop(); err != nil {
			fatalf("%v", err)
		}
		fmt.Println("AckTier OS service stopped.")

	case "restart":
		checkServiceEnrollment("restart", rest)
		if err := service.Restart(); err != nil {
			fatalf("%v", err)
		}
		fmt.Println("AckTier OS service restarted.")

	case "status":
		fs := flag.NewFlagSet("service status", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output raw JSON")
		_ = fs.Parse(rest)

		st, err := service.QueryStatus()
		if err != nil {
			fatalf("%v", err)
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(st)
			return
		}
		fmt.Printf("Service   : %s (%s)\nInstalled : %t\nState     : %s\nIPC       : %s\nStateFile : %s\nLogFile   : %s\n",
			st.ServiceName, st.Backend, st.Installed, st.State, st.IPCAddr, st.StatePath, st.LogPath)

	default:
		printServiceUsage()
		os.Exit(1)
	}
}

func checkServiceEnrollment(action string, args []string) {
	fs := flag.NewFlagSet("service "+action, flag.ExitOnError)
	requireJoined := fs.Bool("require-joined", false, "Require the service to have verified center enrollment")
	_ = fs.Parse(args)
	if !*requireJoined {
		return
	}
	st := installedServiceProfile()
	if err := requireSavedEnrollment(st.StatePath); err != nil {
		failEnrollment(err)
	}
}

func installedServiceProfile() service.StatusInfo {
	st, err := service.QueryStatus()
	if err != nil {
		fatalf("query installed service: %v", err)
	}
	if !st.Installed || st.StatePath == "" {
		if st.Installed && !service.HasAdministratorAccess() {
			fatalf("administrator privileges are required to read the installed service configuration")
		}
		fatalf("could not determine the installed service state file")
	}
	return st
}

func joinInstalledService(args []string) {
	fs := flag.NewFlagSet("service join", flag.ExitOnError)
	requestFile := fs.String("request-file", "", "Read the enrollment JSON from a private file instead of stdin")
	_ = fs.Parse(args)
	if fs.NArg() != 0 {
		fatalf("unexpected arguments to service join")
	}
	if !service.HasAdministratorAccess() {
		fatalf("administrator privileges are required to enroll the installed service")
	}
	st := installedServiceProfile()
	if st.Running {
		fatalf("stop the system service or use its LocalAPI to join")
	}
	input := os.Stdin
	if *requestFile != "" {
		var err error
		input, err = os.Open(*requestFile)
		if err != nil {
			fatalf("open enrollment request: %v", err)
		}
		defer input.Close()
		if info, err := input.Stat(); err != nil || !info.Mode().IsRegular() {
			fatalf("enrollment request must be a regular file")
		}
	}
	joinFromInput(st.StatePath, input)
}

func printServiceUsage() {
	fmt.Fprintln(os.Stderr, `Usage:
  acktierd service install [--state <path>] [--ipc <endpoint>] [--server <url>] [--auth-key <key>] [--owner-trust <trust.json>] [--trusted-dir <dir>] [--require-joined] [--import-enrollment <path>]
  acktierd service uninstall
  acktierd service join [--request-file <path>]
  acktierd service start [--require-joined]
  acktierd service stop
  acktierd service restart [--require-joined]
  acktierd service status [--json]`)
}
