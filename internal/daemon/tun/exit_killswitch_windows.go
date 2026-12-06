//go:build windows

package tun

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	fwpErrAlreadyExists = syscall.Errno(0x80320009)
	fwpErrNotFound      = syscall.Errno(0x80320001)
)

var (
	// Fixed GUIDs so AckTier can deterministically replace or remove persistent
	// non-dynamic WFP kill-switch filters after daemon restarts or crashes.
	acktierPersistentKSProviderKey = windows.GUID{
		Data1: 0x6b2f5a1c, Data2: 0x91e4, Data3: 0x4c8d,
		Data4: [8]byte{0xa7, 0x3b, 0x41, 0x90, 0x2e, 0x5c, 0x81, 0x01},
	}
	acktierPersistentKSSubLayerKey = windows.GUID{
		Data1: 0x6b2f5a1c, Data2: 0x91e4, Data3: 0x4c8d,
		Data4: [8]byte{0xa7, 0x3b, 0x41, 0x90, 0x2e, 0x5c, 0x81, 0x02},
	}

	procFwpmProviderDeleteByKey0       = fwpuclntDLL.NewProc("FwpmProviderDeleteByKey0")
	procFwpmSubLayerDeleteByKey0       = fwpuclntDLL.NewProc("FwpmSubLayerDeleteByKey0")
	procFwpmFilterCreateEnumHandle0    = fwpuclntDLL.NewProc("FwpmFilterCreateEnumHandle0")
	procFwpmFilterEnum0                = fwpuclntDLL.NewProc("FwpmFilterEnum0")
	procFwpmFilterDestroyEnumHandle0   = fwpuclntDLL.NewProc("FwpmFilterDestroyEnumHandle0")
	procFwpmFilterDeleteById0          = fwpuclntDLL.NewProc("FwpmFilterDeleteById0")
)

type fwpmFilterEnumTemplate0 struct {
	providerKey             *windows.GUID
	layerKey                windows.GUID
	enumType                uint32
	flags                   uint32
	providerContextTemplate uintptr
	numFilterConditions     uint32
	filterCondition         uintptr
	actionMask              uint32
	calloutKey              *windows.GUID
}

func (d *windowsTUN) syncPersistentKillSwitch(plan RoutePlan, allowed []windowsExitLAN) error {
	// Unit tests inject openExitGuardFn without real Windows WFP privileges.
	if d.openExitGuardFn != nil || d.closeExitGuardFn != nil {
		return nil
	}
	want := plan.Exit && plan.ExitNoFallback
	if !want {
		if !d.persistentKSActive && d.persistentKSRecovered {
			return nil
		}
		err := removeWindowsPersistentKillSwitch()
		if err == nil {
			d.persistentKSActive = false
			d.persistentKSLANs = nil
			d.persistentKSRecovered = true
		}
		return err
	}
	if d.persistentKSActive && slices.Equal(d.persistentKSLANs, allowed) {
		return nil
	}
	if err := installWindowsPersistentKillSwitch(uint64(d.luid), allowed); err != nil {
		return fmt.Errorf("install persistent WFP kill-switch: %w", err)
	}
	d.persistentKSActive = true
	d.persistentKSLANs = slices.Clone(allowed)
	d.persistentKSRecovered = true
	return nil
}

func openNonDynamicWFPSession() (uintptr, error) {
	sessDisp, err := newWFPDisplayData("AckTier Persistent Exit Kill-Switch", "Fail-closed exit lock surviving daemon restart or crash")
	if err != nil {
		return 0, err
	}
	sessCfg := fwpmSession0{
		displayData:          sessDisp,
		flags:                0, // Persistent across process restarts/crashes
		txnWaitTimeoutInMSec: windows.INFINITE,
	}
	var session uintptr
	if err := wfpCall(procFwpmEngineOpen0, 0, rpcCAuthnWinNT, 0, uintptr(unsafe.Pointer(&sessCfg)), uintptr(unsafe.Pointer(&session))); err != nil {
		return 0, fmt.Errorf("FwpmEngineOpen0: %w", err)
	}
	runtime.KeepAlive(&sessCfg)
	return session, nil
}

func deletePersistentKSFilters(session uintptr) error {
	tmpl := fwpmFilterEnumTemplate0{
		providerKey: &acktierPersistentKSProviderKey,
		actionMask:  0xFFFFFFFF,
	}
	var enumHandle uintptr
	if err := wfpCall(procFwpmFilterCreateEnumHandle0, session, uintptr(unsafe.Pointer(&tmpl)), uintptr(unsafe.Pointer(&enumHandle))); err != nil {
		return fmt.Errorf("FwpmFilterCreateEnumHandle0: %w", err)
	}
	runtime.KeepAlive(&tmpl)
	defer func() {
		_ = wfpCall(procFwpmFilterDestroyEnumHandle0, session, enumHandle)
	}()

	var errs error
	for {
		var entries **fwpmFilter0
		var returned uint32
		if err := wfpCall(procFwpmFilterEnum0, session, enumHandle, 128, uintptr(unsafe.Pointer(&entries)), uintptr(unsafe.Pointer(&returned))); err != nil {
			errs = errors.Join(errs, fmt.Errorf("FwpmFilterEnum0: %w", err))
			break
		}
		if returned == 0 || entries == nil {
			break
		}
		ptrs := unsafe.Slice(entries, returned)
		for _, f := range ptrs {
			if f == nil {
				continue
			}
			if err := wfpCall(procFwpmFilterDeleteById0, session, uintptr(f.filterID)); err != nil && !errors.Is(err, fwpErrNotFound) {
				errs = errors.Join(errs, fmt.Errorf("FwpmFilterDeleteById0: %w", err))
			}
		}
		_, _, _ = syscall.SyscallN(procFwpmFreeMemory0.Addr(), uintptr(unsafe.Pointer(&entries)))
		if returned < 128 {
			break
		}
	}
	return errs
}

func installWindowsPersistentKillSwitch(luid uint64, allowed []windowsExitLAN) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe16, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	var appID *fwpByteBlob
	if err := wfpCall(procFwpmGetAppIdFromFileName0, uintptr(unsafe.Pointer(exe16)), uintptr(unsafe.Pointer(&appID))); err != nil {
		return fmt.Errorf("FwpmGetAppIdFromFileName0: %w", err)
	}
	defer func() {
		_, _, _ = syscall.SyscallN(procFwpmFreeMemory0.Addr(), uintptr(unsafe.Pointer(&appID)))
	}()

	session, err := openNonDynamicWFPSession()
	if err != nil {
		return err
	}
	defer func() { _ = closeDNSGuardSession(session) }()

	if err := wfpCall(procFwpmTransactionBegin0, session, 0); err != nil {
		return fmt.Errorf("FwpmTransactionBegin0: %w", err)
	}
	abort := func(cause error) error {
		_ = wfpCall(procFwpmTransactionAbort0, session)
		return cause
	}

	provDisp, err := newWFPDisplayData("AckTier Persistent Kill-Switch", "Fail-closed exit lock")
	if err != nil {
		return abort(err)
	}
	provider := fwpmProvider0{providerKey: acktierPersistentKSProviderKey, displayData: provDisp}
	if err := wfpCall(procFwpmProviderAdd0, session, uintptr(unsafe.Pointer(&provider)), 0); err != nil && !errors.Is(err, fwpErrAlreadyExists) {
		return abort(fmt.Errorf("FwpmProviderAdd0: %w", err))
	}

	subDisp, err := newWFPDisplayData("AckTier Persistent Exit Kill-Switch", "Block non-exit traffic even if daemon stops")
	if err != nil {
		return abort(err)
	}
	sublayer := fwpmSublayer0{
		subLayerKey: acktierPersistentKSSubLayerKey,
		displayData: subDisp,
		providerKey: &acktierPersistentKSProviderKey,
		weight:      ^uint16(0) - 1,
	}
	if err := wfpCall(procFwpmSubLayerAdd0, session, uintptr(unsafe.Pointer(&sublayer)), 0); err != nil && !errors.Is(err, fwpErrAlreadyExists) {
		return abort(fmt.Errorf("FwpmSubLayerAdd0: %w", err))
	}

	if err := deletePersistentKSFilters(session); err != nil {
		return abort(err)
	}

	defaultLayers := []windows.GUID{fwpmLayerALEAuthConnectV4, fwpmLayerALEAuthConnectV6, fwpmLayerALEAuthRecvAcceptV4, fwpmLayerALEAuthRecvAcceptV6}
	specs := buildWindowsExitGuard(luid, appID, allowed)
	for _, spec := range specs {
		disp, err := newWFPDisplayData(spec.name, "")
		if err != nil {
			return abort(err)
		}
		layers := spec.layers
		if len(layers) == 0 {
			layers = defaultLayers
		}
		for _, layer := range layers {
			var filterID uint64
			filter := fwpmFilter0{
				displayData:         disp,
				providerKey:         &acktierPersistentKSProviderKey,
				layerKey:            layer,
				subLayerKey:         acktierPersistentKSSubLayerKey,
				weight:              fwpValue0{kind: fwpDataTypeUint8, value: uintptr(spec.weight)},
				numFilterConditions: uint32(len(spec.conditions)),
				filterCondition:     unsafe.SliceData(spec.conditions),
				action:              fwpmAction0{kind: spec.action},
			}
			if err := wfpCall(procFwpmFilterAdd0, session, uintptr(unsafe.Pointer(&filter)), 0, uintptr(unsafe.Pointer(&filterID))); err != nil {
				return abort(fmt.Errorf("FwpmFilterAdd0(%s): %w", spec.name, err))
			}
			runtime.KeepAlive(&filter)
		}
		runtime.KeepAlive(disp)
	}
	runtime.KeepAlive(specs)
	runtime.KeepAlive(&provider)
	runtime.KeepAlive(&sublayer)

	if err := wfpCall(procFwpmTransactionCommit0, session); err != nil {
		return abort(fmt.Errorf("FwpmTransactionCommit0: %w", err))
	}
	return nil
}

func removeWindowsPersistentKillSwitch() error {
	session, err := openNonDynamicWFPSession()
	if err != nil {
		return err
	}
	defer func() { _ = closeDNSGuardSession(session) }()

	if err := wfpCall(procFwpmTransactionBegin0, session, 0); err != nil {
		return fmt.Errorf("FwpmTransactionBegin0: %w", err)
	}
	abort := func(cause error) error {
		_ = wfpCall(procFwpmTransactionAbort0, session)
		return cause
	}
	if err := deletePersistentKSFilters(session); err != nil {
		return abort(err)
	}
	if err := wfpCall(procFwpmSubLayerDeleteByKey0, session, uintptr(unsafe.Pointer(&acktierPersistentKSSubLayerKey))); err != nil && !errors.Is(err, fwpErrNotFound) {
		return abort(fmt.Errorf("FwpmSubLayerDeleteByKey0: %w", err))
	}
	if err := wfpCall(procFwpmProviderDeleteByKey0, session, uintptr(unsafe.Pointer(&acktierPersistentKSProviderKey))); err != nil && !errors.Is(err, fwpErrNotFound) {
		return abort(fmt.Errorf("FwpmProviderDeleteByKey0: %w", err))
	}
	if err := wfpCall(procFwpmTransactionCommit0, session); err != nil {
		return abort(fmt.Errorf("FwpmTransactionCommit0: %w", err))
	}
	return nil
}
