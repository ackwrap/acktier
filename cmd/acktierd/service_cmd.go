package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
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
		authKey := fs.String("auth-key", "", "Optional enrollment code for with-code registration")
		hostname := fs.String("hostname", "", "Optional desired node hostname")
		insecureHTTP := fs.Bool("insecure-http", false, "Allow plaintext HTTP/Relay to non-loopback server (lab testing only)")
		trustedDir := fs.String("trusted-dir", "auto", "Signing directory (auto: next to daemon state; empty: disabled)")
		tunMode := fs.String("tun", "auto", "TUN device mode: auto | os | memory")
		requireJoined := fs.Bool("require-joined", false, "Require verified center enrollment before installing and starting")
		importEnrollment := fs.String("import-enrollment", "", "Use enrolled node state to initialize an absent system profile")
		desktopEndpoint := fs.String("desktop-endpoint", "", "Shut down the matching desktop daemon before importing its enrollment")
		desktopInstance := fs.String("desktop-instance", "", "Instance ID of the desktop daemon being handed off")
		desktopOptions := fs.String("desktop-options", "", "Desktop daemon options JSON")
		preserveConfig := fs.Bool("preserve-config", false, "Replace the installed executable without replacing existing service settings")
		_ = fs.Parse(rest)
		if *preserveConfig {
			if runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
				fatalf("--preserve-config is supported on Windows and macOS")
			}
			if fs.NFlag() != 1 || fs.NArg() != 0 {
				fatalf("--preserve-config cannot be combined with service configuration arguments")
			}
		}

		var extra []string
		var verifyNewUnit func() error
		var operatorUID string
		if (*desktopEndpoint == "") != (*desktopInstance == "") || (*desktopEndpoint != "" && *importEnrollment == "") {
			fatalf("desktop handoff requires --desktop-endpoint, --desktop-instance and --import-enrollment")
		}
		if *importEnrollment != "" {
			if !service.HasAdministratorAccess() {
				fatalf("administrator privileges are required to initialize system enrollment")
			}
			if runtime.GOOS == "linux" || *desktopEndpoint != "" {
				st, err := service.QueryStatus()
				if err != nil || st.Installed {
					fatalf("desktop handoff requires an absent system service")
				}
			}
			if runtime.GOOS == "linux" {
				operatorUID = os.Getenv("PKEXEC_UID")
				if operatorUID == "" {
					operatorUID = "0"
				}
				verifyNewUnit = func() error { return waitForImportedService(*ipcAddr, *statePath) }
			}
			if *desktopEndpoint != "" {
				if err := releaseDesktopEnrollment(*desktopEndpoint, *desktopInstance, *importEnrollment); err != nil {
					fatalf("handoff desktop daemon: %v", err)
				}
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
		if err := writeDesktopOptions(*statePath, *desktopOptions); err != nil {
			fatalf("save desktop options: %v", err)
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
		if *hostname != "" {
			extra = append(extra, "-hostname", *hostname)
		}
		if *insecureHTTP {
			extra = append(extra, "-insecure-http")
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
			StatePath:      *statePath,
			IPCAddr:        *ipcAddr,
			ExtraArgs:      extra,
			PreserveConfig: *preserveConfig,
			VerifyNewUnit:  verifyNewUnit,
			IPCOperatorUID: operatorUID,
		}); err != nil {
			fatalf("%v", err)
		}
		st, _ := service.QueryStatus()
		if *preserveConfig {
			*ipcAddr, *statePath = st.IPCAddr, st.StatePath
		}
		fmt.Printf("Installed and started %s (%s)\n  IPC Endpoint : %s\n  State File   : %s\n",
			st.ServiceName, st.Backend, *ipcAddr, *statePath)

	case "uninstall", "remove":
		if err := service.Uninstall(); err != nil {
			fatalf("%v", err)
		}
		fmt.Println("AckTier OS service uninstalled.")

	case "join":
		joinInstalledService(rest)

	case "forget-enrollment":
		fs := flag.NewFlagSet("service forget-enrollment", flag.ExitOnError)
		expectedState := fs.String("expected-state", "", "Current installed service state file")
		_ = fs.Parse(rest)
		if fs.NArg() != 0 || *expectedState == "" {
			fatalf("forget-enrollment requires --expected-state")
		}
		if !service.HasAdministratorAccess() {
			fatalf("administrator privileges are required to delete system enrollment")
		}
		st := installedServiceProfile()
		if filepath.Clean(st.StatePath) != filepath.Clean(*expectedState) {
			fatalf("installed service profile changed; enrollment was not deleted")
		}
		if st.Running {
			fatalf("stop the system service before deleting its enrollment")
		}
		if err := forgetServiceEnrollment(st.StatePath); err != nil {
			fatalf("delete system enrollment: %v", err)
		}

	case "configure-desktop":
		fs := flag.NewFlagSet("service configure-desktop", flag.ExitOnError)
		state := fs.String("state", "", "Local desktop state file")
		options := fs.String("desktop-options", "", "Desktop daemon options JSON")
		_ = fs.Parse(rest)
		if fs.NArg() != 0 || *state == "" || *options == "" {
			fatalf("configure-desktop requires --state and --desktop-options")
		}
		if err := writeDesktopOptions(*state, *options); err != nil {
			fatalf("save desktop options: %v", err)
		}

	case "start":
		prepareServiceStart("start", rest)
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
		if err := restartSystemService(rest); err != nil {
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

func forgetServiceEnrollment(statePath string) error {
	lock, err := lockExclusiveFile(statePath + ".lock")
	if err != nil {
		return err
	}
	defer lock.Close()
	info, err := os.Lstat(statePath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("service state is not a regular file")
	}
	return os.Remove(statePath)
}

func prepareServiceStart(action string, args []string) {
	fs := flag.NewFlagSet("service "+action, flag.ExitOnError)
	requireJoined := fs.Bool("require-joined", false, "Require the service to have verified center enrollment")
	options := fs.String("desktop-options", "", "Desktop daemon options JSON")
	_ = fs.Parse(args)
	if !*requireJoined && *options == "" {
		return
	}
	st := installedServiceProfile()
	if *requireJoined {
		if err := requireSavedEnrollment(st.StatePath); err != nil {
			failEnrollment(err)
		}
	}
	if err := writeDesktopOptions(st.StatePath, *options); err != nil {
		fatalf("save desktop options: %v", err)
	}
}

func restartSystemService(args []string) error {
	fs := flag.NewFlagSet("service restart", flag.ContinueOnError)
	requireJoined := fs.Bool("require-joined", false, "Require the service to have verified center enrollment")
	options := fs.String("desktop-options", "", "Desktop daemon options JSON")
	expectedPID := fs.Uint("expected-pid", 0, "Require this running system service process")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected service restart arguments")
	}
	if *expectedPID != 0 {
		current, err := service.QueryStatus()
		if err != nil {
			return fmt.Errorf("query installed service: %w", err)
		}
		if !current.Running || uint(current.PID) != *expectedPID {
			return fmt.Errorf("system service process changed before restart")
		}
	}
	if *options == "" && !*requireJoined {
		return service.Restart()
	}
	st := installedServiceProfile()
	if *requireJoined {
		if err := requireSavedEnrollment(st.StatePath); err != nil {
			failEnrollment(err)
		}
	}
	if err := writeDesktopOptions(st.StatePath, *options); err != nil {
		return fmt.Errorf("save desktop options: %w", err)
	}
	return service.Restart()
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
  acktierd service install [--state <path>] [--ipc <endpoint>] [--server <url>] [--auth-key <key>] [--hostname <name>] [--insecure-http] [--trusted-dir <dir>] [--require-joined] [--import-enrollment <path>] [--desktop-endpoint <endpoint> --desktop-instance <id>]
  acktierd service install --preserve-config  (Windows/macOS installer upgrade)
  acktierd service uninstall
  acktierd service join [--request-file <path>]
  acktierd service forget-enrollment --expected-state <path>
  acktierd service start [--require-joined]
  acktierd service stop
  acktierd service restart [--require-joined] [--expected-pid <pid>]
  acktierd service status [--json]`)
}
