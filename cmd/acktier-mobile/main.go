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
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/secfile"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
	"golang.org/x/sys/unix"
)

type command struct {
	ICMPSimulation     *types.ICMPSimulation     `json:"icmpSimulation"`
	PeerTransport      types.TransportProto      `json:"peerTransport"`
	PeerRelay          string                    `json:"peerRelay"`
	Hops               []types.PeerRelayHopSpec  `json:"hops"`
	Action             string                    `json:"action"`
	Directory          string                    `json:"directory"`
	Join               mobilevpn.JoinRequest     `json:"join"`
	Trusted            mobilevpn.TrustedRequest  `json:"trusted"`
	Preferences        mobilevpn.UIPreferences   `json:"preferences"`
	TransportListeners *types.TransportListeners `json:"transportListeners"`
	Trust              string                    `json:"trust"`
	Target             string                    `json:"target"`
	FD                 *int                      `json:"fd"`
	Generation         uint64                    `json:"generation"`
	Hostname           string                    `json:"hostname"`
	AutoIPv6           bool                      `json:"autoIpv6"`
	Relays             []string                  `json:"relays"`
	TTLSeconds         int64                     `json:"ttlSeconds"`
	AutoApprove        bool                      `json:"autoApprove"`
	Invite             string                    `json:"invite"`
	NodeKey            string                    `json:"nodeKey"`
	Passphrase         string                    `json:"passphrase"`
	Recovery           json.RawMessage           `json:"recovery"`
	MinVersion         uint64                    `json:"minVersion"`
}

type reply struct {
	Status *mobilevpn.Status `json:"status,omitempty"`
	Data   any               `json:"data,omitempty"`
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
	case errors.Is(err, mobilevpn.ErrNotRunning):
		code = "daemon_unreachable"
	case errors.Is(err, mobilevpn.ErrStaleInterface):
		code = "vpn_routes_changed"
	case errors.Is(err, context.DeadlineExceeded):
		code = "timeout"
	case strings.Contains(err.Error(), "no owner configured:"):
		code = "daemon_enrollment_trust_missing"
	case strings.Contains(err.Error(), "invalid pairing code"):
		code = "invalid_pairing_code"
	}
	return reply{Code: code, Detail: err.Error()}
}

func run(cmd command) reply {
	mobile.Lock()
	core, err := appCoreLocked(cmd.Directory)
	if err != nil {
		mobile.Unlock()
		return failure(err)
	}
	switch cmd.Action {
	case "ping", "netcheck", "dns", "roam", "setPeerTransport", "setPeerRelay", "setICMPSimulation":
		mobile.Unlock()
		return runDiagnostic(core, cmd)
	}
	defer mobile.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var data any
	switch cmd.Action {
	case "status":
	case "nodeKey":
		err = withProfileLock(cmd.Directory, func() error {
			key, keyErr := core.EnsureNodeKey()
			data = map[string]string{"nodeKey": key}
			return keyErr
		})
	case "savePreferences":
		err = core.SavePreferences(cmd.Preferences)
	case "loadTransportListeners":
		data, err = core.LoadTransportListeners()
	case "saveTransportListeners":
		if cmd.TransportListeners == nil {
			err = errors.New("transport listener settings are required")
		} else {
			err = core.SaveTransportListeners(*cmd.TransportListeners)
		}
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
	case "trustedPair":
		data, err = core.TrustedPair(ctx, cmd.Trusted)
	case "trustedConnect":
		data, err = core.TrustedConnect(ctx, cmd.Trusted.ServerURL)
	case "trustedJoinLocal":
		err = withProfileLock(cmd.Directory, func() error {
			return core.TrustedJoinLocal(ctx, cmd.Trusted.ServerURL)
		})
	case "trustedRequests":
		data, err = core.TrustedList(ctx, cmd.Trusted.ServerURL, "requests")
	case "trustedNodes":
		data, err = core.TrustedList(ctx, cmd.Trusted.ServerURL, "nodes")
	case "trustedKeyList":
		data, err = core.TrustedList(ctx, cmd.Trusted.ServerURL, "key-list")
	case "trustedKeyCreate":
		data, err = core.TrustedCreateKey(ctx, cmd.Trusted)
	case "trustedKeyRevoke":
		err = core.TrustedRevokeKey(ctx, cmd.Trusted)
	case "trustedRequestReject":
		err = core.TrustedRejectRequest(ctx, cmd.Trusted)
	case "trustedPrepareMember":
		data, err = core.TrustedPrepareMember(ctx, cmd.Trusted)
	case "trustedApply":
		var out string
		out, err = core.TrustedPublish(ctx, cmd.Trusted, false)
		data = map[string]string{"message": out}
	case "trustedRenew":
		var out string
		out, err = core.TrustedPublish(ctx, cmd.Trusted, true)
		data = map[string]string{"message": out}
	case "p2pStatus":
		data, err = core.P2PStatus()
	case "p2pInit":
		err = withProfileLockIfIdle(cmd.Directory, func() error {
			st, pErr := core.P2PInit(ctx, client.DecentralizedInitRequest{
				Hostname: cmd.Hostname,
				AutoIPv6: cmd.AutoIPv6,
				Relays:   cmd.Relays,
			})
			if pErr != nil {
				return pErr
			}
			data = st
			return nil
		})
	case "p2pInvite":
		if cmd.TTLSeconds < 0 {
			err = errors.New("ttlSeconds must not be negative")
		} else {
			data, err = core.P2PInvite(time.Duration(cmd.TTLSeconds)*time.Second, cmd.AutoApprove)
		}
	case "p2pJoin":
		err = withProfileLockIfIdle(cmd.Directory, func() error {
			st, pErr := core.P2PJoin(ctx, client.DecentralizedJoinRequest{
				Invite:   cmd.Invite,
				Hostname: cmd.Hostname,
			})
			if pErr != nil {
				return pErr
			}
			data = st
			return nil
		})
	case "p2pApprove":
		data, err = core.P2PApprove(cmd.NodeKey)
	case "p2pRevoke":
		data, err = core.P2PRevoke(cmd.NodeKey)
	case "p2pRecoveryExport":
		var blob json.RawMessage
		blob, err = core.P2PRecoveryExport(cmd.Passphrase)
		if err == nil {
			data = map[string]any{"recovery": blob}
		}
	case "p2pRecoveryImport":
		var recoveryBytes []byte
		recoveryBytes, err = mobilevpn.DecodeRecoveryBundle(cmd.Recovery)
		if err == nil {
			err = withProfileLockIfIdle(cmd.Directory, func() error {
				st, pErr := core.P2PRecoveryImport(ctx, client.DecentralizedRecoveryImportRequest{
					Recovery:   recoveryBytes,
					Passphrase: cmd.Passphrase,
					Hostname:   cmd.Hostname,
					AutoIPv6:   cmd.AutoIPv6,
					Relays:     cmd.Relays,
					MinVersion: cmd.MinVersion,
				})
				if pErr != nil {
					return pErr
				}
				data = st
				return nil
			})
		}
	default:
		err = errors.New("unrecognized mobile VPN command")
	}
	return commandReply(core, data, err)
}

func runDiagnostic(core *mobilevpn.Controller, cmd command) reply {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var data any
	var err error
	switch cmd.Action {
	case "ping":
		data, err = core.Ping(ctx, cmd.Target)
	case "netcheck":
		data, err = core.NetCheck(ctx)
	case "dns":
		data, err = core.LookupDNS(cmd.Target)
	case "roam":
		err = core.Roam()
	case "setICMPSimulation":
		if cmd.ICMPSimulation == nil {
			return failure(errors.New("missing ICMP simulation settings"))
		}
		err = core.SetICMPSimulation(*cmd.ICMPSimulation)
	case "setPeerTransport":
		err = core.SetPeerTransport(cmd.Target, cmd.PeerTransport)
	case "setPeerRelay":
		err = core.SetPeerRelayPath(cmd.Target, cmd.PeerRelay, cmd.Hops)
	}
	return commandReply(core, data, err)
}

func commandReply(core *mobilevpn.Controller, data any, err error) reply {
	if err != nil {
		return failure(err)
	}
	status, err := core.Status()
	if err != nil {
		return failure(err)
	}
	return reply{Status: &status, Data: data}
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

func withProfileLock(directory string, fn func() error) error {
	lock, err := lockProfile(directory)
	if err != nil {
		return err
	}
	return errors.Join(fn(), lock.Close())
}

func withProfileLockIfIdle(directory string, fn func() error) error {
	if mobile.session != nil {
		return fn()
	}
	return withProfileLock(directory, fn)
}

func enrollLocked(ctx context.Context, core *mobilevpn.Controller, cmd command) error {
	return withProfileLock(cmd.Directory, func() error {
		return core.Enroll(ctx, cmd.Join)
	})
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

const maxCommandBytes = owner.MaxPayload + 64<<10

//export AckTierRequest
func AckTierRequest(data unsafe.Pointer, size C.int) *C.char {
	var response reply
	var cmd command
	if size <= 0 || size > maxCommandBytes || json.Unmarshal(C.GoBytes(data, size), &cmd) != nil {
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
