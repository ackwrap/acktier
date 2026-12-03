//go:build cgo && (android || ios)

package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/ackwrap/acktier/internal/daemon/engine"
	"github.com/ackwrap/acktier/internal/daemon/enrollment"
	"github.com/ackwrap/acktier/internal/daemon/mobilevpn"
	"github.com/ackwrap/acktier/internal/secfile"
	"golang.org/x/sys/unix"
)

type command struct {
	Action     string                `json:"action"`
	Directory  string                `json:"directory"`
	Join       mobilevpn.JoinRequest `json:"join"`
	Trust      string                `json:"trust"`
	FD         *int                  `json:"fd"`
	Generation uint64                `json:"generation"`
}

type reply struct {
	Status *mobilevpn.Status `json:"status,omitempty"`
	Code   string            `json:"code,omitempty"`
	Detail string            `json:"detail,omitempty"`
}

var mobile struct {
	sync.Mutex
	directory string
	core      *mobilevpn.Controller
	session   *os.File
}

func appCoreLocked(directory string) (*mobilevpn.Controller, error) {
	if !filepath.IsAbs(directory) {
		return nil, errors.New("mobile VPN state requires an absolute app directory")
	}
	if mobile.core == nil {
		mobile.directory = directory
		mobile.core = mobilevpn.New(directory)
	}
	if directory != mobile.directory {
		return nil, errors.New("mobile VPN state directory changed")
	}
	return mobile.core, nil
}

func failure(err error) reply {
	code := "vpn_operation_failed"
	switch {
	case errors.Is(err, enrollment.ErrRequired):
		code = "vpn_enrollment_required"
	case errors.Is(err, engine.ErrAwaitingOwner):
		code = "daemon_enrollment_pending"
	case errors.Is(err, mobilevpn.ErrRunning):
		code = "vpn_enrollment_busy"
	case errors.Is(err, mobilevpn.ErrStaleInterface):
		code = "vpn_routes_changed"
	case strings.Contains(err.Error(), "no owner configured:"):
		code = "daemon_enrollment_trust_missing"
	}
	return reply{Code: code, Detail: err.Error()}
}

func run(cmd command) reply {
	mobile.Lock()
	defer mobile.Unlock()
	core, err := appCoreLocked(cmd.Directory)
	if err != nil {
		return failure(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	switch cmd.Action {
	case "status":
	case "join":
		err = enrollLocked(ctx, core, cmd)
	case "importTrust":
		if err := core.ImportTrust([]byte(cmd.Trust)); err != nil {
			return reply{Code: "enrollment_trust_import_failed", Detail: err.Error()}
		}
	case "forgetTrust":
		if err := core.ForgetTrust(); err != nil {
			return reply{Code: "enrollment_trust_remove_failed", Detail: err.Error()}
		}
	case "start":
		err = startLocked(ctx, core, cmd.Directory)
	case "attach":
		err = attach(core, cmd)
	case "stop":
		err = core.Stop()
		if mobile.session != nil {
			err = errors.Join(err, mobile.session.Close())
			mobile.session = nil
		}
	default:
		err = errors.New("unrecognized mobile VPN command")
	}
	if err != nil {
		return failure(err)
	}
	status, err := core.Status()
	if err != nil {
		return failure(err)
	}
	return reply{Status: &status}
}

func lockProfile(directory string) (*os.File, error) {
	if err := secfile.EnsurePrivateDir(directory); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(filepath.Join(directory, "node.lock"), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = file.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, mobilevpn.ErrRunning
		}
		return nil, err
	}
	return file, nil
}

func enrollLocked(ctx context.Context, core *mobilevpn.Controller, cmd command) error {
	lock, err := lockProfile(cmd.Directory)
	if err != nil {
		return err
	}
	return errors.Join(core.Enroll(ctx, cmd.Join), lock.Close())
}

func startLocked(ctx context.Context, core *mobilevpn.Controller, directory string) error {
	if mobile.session != nil {
		return nil
	}
	lock, err := lockProfile(directory)
	if err != nil {
		return err
	}
	if err := core.Start(ctx); err != nil {
		return errors.Join(err, lock.Close())
	}
	mobile.session = lock
	return nil
}

func attach(core *mobilevpn.Controller, cmd command) error {
	if cmd.FD == nil || *cmd.FD < 0 {
		return errors.New("the mobile VPN did not provide a packet descriptor")
	}
	fd, err := unix.FcntlInt(uintptr(*cmd.FD), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return err
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return err
	}
	return core.Attach(cmd.Generation, os.NewFile(uintptr(fd), "mobile VPN"))
}

//export AckTierRequest
func AckTierRequest(data unsafe.Pointer, size C.int) *C.char {
	var response reply
	var cmd command
	if size <= 0 || size > 32<<10 || json.Unmarshal(C.GoBytes(data, size), &cmd) != nil {
		response = failure(errors.New("invalid mobile VPN command"))
	} else {
		response = run(cmd)
	}
	raw, err := json.Marshal(response)
	if err != nil {
		return C.CString(`{"code":"vpn_operation_failed"}`)
	}
	return C.CString(string(raw))
}

func main() {}
