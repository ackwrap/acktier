package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/engine"
	"github.com/ackwrap/acktier/internal/daemon/enrollment"
	"github.com/ackwrap/acktier/internal/daemon/localapi"
	"github.com/ackwrap/acktier/internal/secfile"
	"github.com/ackwrap/acktier/pkg/client"
)

var errJoinRequired = enrollment.ErrRequired

const (
	exitJoinRequired = 20
	exitJoinPending  = 21
)

func desktopHandoffTransport(endpoint string) (string, error) {
	if runtime.GOOS == "windows" && strings.EqualFold(endpoint, localapi.DefaultIPCAddr()) {
		return "pipe", nil
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("invalid local desktop daemon endpoint")
	}
	switch u.Scheme {
	case "unix":
		if runtime.GOOS == "windows" || u.Host != "" || !filepath.IsAbs(u.Path) {
			return "", errors.New("desktop daemon must use an absolute Unix socket path")
		}
	case "http":
		if !isLoopbackAddr(u.Host) || u.Path != "" {
			return "", errors.New("desktop daemon must use a loopback HTTP endpoint")
		}
	default:
		return "", errors.New("desktop daemon endpoint is not local")
	}
	return u.Scheme, nil
}

func releaseDesktopEnrollment(endpoint, instanceID, source string) error {
	transport, err := desktopHandoffTransport(endpoint)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	saved, err := enrollment.Decode(raw)
	if err != nil {
		return err
	}
	if !saved.Ready {
		return errJoinRequired
	}
	dc := client.NewDaemonClient(endpoint, nil)
	if transport == "http" {
		var credentials struct {
			Token string `json:"localApiToken"`
		}
		if err := json.Unmarshal(raw, &credentials); err != nil {
			return err
		}
		if credentials.Token == "" {
			return errors.New("desktop enrollment has no LocalAPI token")
		}
		dc.SetToken(credentials.Token)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return dc.ShutdownDesktopForService(ctx, instanceID, saved.ServerURL, saved.NodeKey)
}

// The unit can be active before the daemon has opened IPC or rejoined the
// center. Keep the installer alive until the imported identity is serving.
func waitForImportedService(endpoint, statePath string) error {
	saved, err := enrollment.Read(statePath)
	if err != nil {
		return err
	}
	dc := client.NewDaemonClient(endpoint, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		st, err := dc.Status(ctx)
		if err == nil && st.ServerURL == saved.ServerURL && st.SelfNodePublicKey == saved.NodeKey.String() && st.NetworkAuthorized {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("system service did not confirm imported enrollment: %w", ctx.Err())
		case <-tick.C:
		}
	}
}

func importSavedEnrollment(source, target string) error {
	path := source + ".lock"
	lock, err := lockExclusiveFile(path)
	// The desktop's shutdown request closes IPC before the daemon finishes
	// cleanup and releases its state file.
	for deadline := time.Now().Add(5 * time.Second); enrollmentLockBusy(err) && time.Now().Before(deadline); {
		time.Sleep(50 * time.Millisecond)
		lock, err = lockExclusiveFile(path)
	}
	if err != nil {
		return fmt.Errorf("lock enrolled node state: %w", err)
	}
	defer lock.Close()
	raw, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	enrolled, err := enrollment.Decode(raw)
	if err != nil {
		return err
	}
	if !enrolled.Ready {
		return errJoinRequired
	}
	if err := secfile.EnsurePrivateDir(filepath.Dir(target)); err != nil {
		return err
	}
	if err := secfile.CheckPrivateFile(target); err == nil {
		existing, err := enrollment.Read(target)
		if err != nil {
			return err
		}
		if !existing.Ready {
			return errJoinRequired
		}
		if existing.ServerURL != enrolled.ServerURL || existing.NodeKey != enrolled.NodeKey || existing.MachineKey != enrolled.MachineKey ||
			existing.Owner.Trust.PublicKey != enrolled.Owner.Trust.PublicKey {
			return errors.New("the system profile contains a different enrolled node")
		}
		if err := enrolled.Owner.Checkpoint.Check(existing.Owner.Checkpoint, enrolled.Owner.Trust.MinimumVersion); err != nil {
			return fmt.Errorf("system profile authorization: %w", err)
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return secfile.WriteNewPrivate(target, raw)
}

func requireSavedEnrollment(path string) error {
	saved, err := enrollment.Read(path)
	if err != nil {
		return fmt.Errorf("read node enrollment: %w", err)
	}
	if !saved.Ready {
		return errJoinRequired
	}
	return nil
}

func runJoin(args []string) {
	fs := flag.NewFlagSet("join", flag.ExitOnError)
	path := fs.String("state", "./data/acktierd-state.json", "Persist the enrolled node identity in this state file")
	status := fs.Bool("status", false, "Report whether signed enrollment is saved without starting a node")
	stage := fs.String("stage-request", "", "Save stdin as a private request file for an elevated service join")
	_ = fs.Parse(args)
	if fs.NArg() != 0 || strings.TrimSpace(*path) == "" || (*status && *stage != "") {
		fatalf("join requires a persistent state file")
	}
	if *status {
		saved, err := enrollment.Read(*path)
		if err != nil {
			fatalf("read node enrollment: %v", err)
		}
		if err := json.NewEncoder(os.Stdout).Encode(saved); err != nil {
			fatalf("%v", err)
		}
		return
	}
	if *stage != "" {
		request, err := readEnrollmentRequest(os.Stdin)
		if err != nil {
			fatalf("%v", err)
		}
		raw, err := json.Marshal(request)
		if err == nil {
			err = secfile.WriteNewPrivate(*stage, raw)
		}
		if err != nil {
			fatalf("stage enrollment request: %v", err)
		}
		return
	}
	joinFromInput(*path, os.Stdin)
}

func readEnrollmentRequest(input io.Reader) (client.UpOptions, error) {
	var request client.UpOptions
	if err := json.NewDecoder(io.LimitReader(input, 64<<10)).Decode(&request); err != nil {
		return request, fmt.Errorf("join expects a JSON registration request: %w", err)
	}
	return request, nil
}

func joinFromInput(path string, input io.Reader) {
	request, err := readEnrollmentRequest(input)
	if err != nil {
		fatalf("%v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := enrollNode(ctx, path, request); err != nil {
		failEnrollment(err)
	}
	fmt.Println("Node enrollment verified.")
}

func failEnrollment(err error) {
	fmt.Fprintln(os.Stderr, err)
	switch {
	case errors.Is(err, errJoinRequired):
		os.Exit(exitJoinRequired)
	case errors.Is(err, engine.ErrAwaitingOwner):
		os.Exit(exitJoinPending)
	default:
		os.Exit(1)
	}
}

func enrollNode(ctx context.Context, path string, request client.UpOptions) error {
	lock, err := lockEnrollmentState(path)
	if err != nil {
		return err
	}
	defer lock.Close()
	tlsCA := strings.TrimSpace(os.Getenv("ACKTIER_TLS_CA"))
	if tlsCA == "" {
		if fs, savedOpts := newDaemonFlagSet(); loadDesktopOptions(path, fs) == nil {
			tlsCA = strings.TrimSpace(savedOpts.tlsCAFile)
		}
	}
	request.OwnerTrustFile = ""
	request.EnrollmentTrust = ""
	request.TrustOnFirstUse = true
	return enrollment.Register(ctx, path, tlsCA, request)
}

func lockEnrollmentState(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	lock, err := lockExclusiveFile(path + ".lock")
	if err != nil {
		return nil, fmt.Errorf("lock node state: %w", err)
	}
	return lock, nil
}
