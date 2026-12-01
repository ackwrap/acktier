//go:build windows

package tun

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	fwpDataTypeEmpty uint = iota
	fwpDataTypeUint8
	fwpDataTypeUint16
	fwpDataTypeUint32
	fwpDataTypeUint64
	fwpDataTypeInt8
	fwpDataTypeInt16
	fwpDataTypeInt32
	fwpDataTypeInt64
	fwpDataTypeFloat
	fwpDataTypeDouble
	fwpDataTypeByteArray16
	fwpDataTypeByteBlob
)

const (
	fwpMatchEqual uint32 = iota
	fwpMatchGreater
	fwpMatchLess
	fwpMatchGreaterOrEqual
	fwpMatchLessOrEqual
	fwpMatchRange
	fwpMatchFlagsAllSet
)

const (
	fwpActionFlagTerminating = 0x00001000
	fwpActionBlock           = 0x00000001 | fwpActionFlagTerminating
	fwpActionPermit          = 0x00000002 | fwpActionFlagTerminating

	fwpConditionFlagIsLoopback = 0x00000001
	fwpmSessionFlagDynamic     = 0x00000001
	rpcCAuthnWinNT             = 10

	ipProtoTCP = 6
	ipProtoUDP = 17

	dnsGuardWeightLoopback = 15
	dnsGuardWeightTunnel   = 14
	dnsGuardWeightSelfApp  = 13
	dnsGuardWeightBlock    = 1
)

var (
	fwpmLayerALEAuthConnectV4 = windows.GUID{
		Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33,
		Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82},
	}
	fwpmLayerALEAuthConnectV6 = windows.GUID{
		Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc,
		Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4},
	}
	fwpmConditionIPLocalInterface = windows.GUID{
		Data1: 0x4cd62a49, Data2: 0x59c3, Data3: 0x4969,
		Data4: [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4},
	}
	fwpmConditionIPProtocol = windows.GUID{
		Data1: 0x3971ef2b, Data2: 0x623e, Data3: 0x4f9a,
		Data4: [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7},
	}
	fwpmConditionIPRemotePort = windows.GUID{
		Data1: 0xc35a604d, Data2: 0xd22b, Data3: 0x4e1a,
		Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b},
	}
	fwpmConditionALEAppID = windows.GUID{
		Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5,
		Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71},
	}
	fwpmConditionFlags = windows.GUID{
		Data1: 0x632ce23b, Data2: 0x5167, Data3: 0x435c,
		Data4: [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c},
	}

	fwpuclntDLL                   = windows.NewLazySystemDLL("fwpuclnt.dll")
	procFwpmEngineOpen0           = fwpuclntDLL.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0          = fwpuclntDLL.NewProc("FwpmEngineClose0")
	procFwpmTransactionBegin0     = fwpuclntDLL.NewProc("FwpmTransactionBegin0")
	procFwpmTransactionCommit0    = fwpuclntDLL.NewProc("FwpmTransactionCommit0")
	procFwpmTransactionAbort0     = fwpuclntDLL.NewProc("FwpmTransactionAbort0")
	procFwpmProviderAdd0          = fwpuclntDLL.NewProc("FwpmProviderAdd0")
	procFwpmSubLayerAdd0          = fwpuclntDLL.NewProc("FwpmSubLayerAdd0")
	procFwpmFilterAdd0            = fwpuclntDLL.NewProc("FwpmFilterAdd0")
	procFwpmGetAppIdFromFileName0 = fwpuclntDLL.NewProc("FwpmGetAppIdFromFileName0")
	procFwpmFreeMemory0           = fwpuclntDLL.NewProc("FwpmFreeMemory0")
)

type fwpByteBlob struct {
	size uint32
	data *byte
}

type fwpValue0 struct {
	kind  uint
	value uintptr
}

type fwpmDisplayData0 struct {
	name        *uint16
	description *uint16
}

type fwpmAction0 struct {
	kind       uint32
	filterType windows.GUID
}

type fwpmFilterCondition0 struct {
	fieldKey       windows.GUID
	matchType      uint32
	conditionValue fwpValue0
}

type fwpmProvider0 struct {
	providerKey  windows.GUID
	displayData  fwpmDisplayData0
	flags        uint32
	providerData fwpByteBlob
	serviceName  *uint16
}

type fwpmSublayer0 struct {
	subLayerKey  windows.GUID
	displayData  fwpmDisplayData0
	flags        uint32
	providerKey  *windows.GUID
	providerData fwpByteBlob
	weight       uint16
}

type fwpmSession0 struct {
	sessionKey           windows.GUID
	displayData          fwpmDisplayData0
	flags                uint32
	txnWaitTimeoutInMSec uint32
	processID            uint32
	sid                  *windows.SID
	username             *uint16
	kernelMode           uint8
}

type dnsGuardFilterSpec struct {
	name       string
	weight     uint8
	action     uint32
	conditions []fwpmFilterCondition0
	layers     []windows.GUID
	references []any // Go objects referenced by WFP condition values.
}

func (d *windowsTUN) syncDNSGuard(active bool) error {
	if active && d.dnsGuardSession != 0 && !d.dnsFallbackActive && !d.dnsFallbackDirty {
		return nil
	}
	if !active && d.dnsGuardSession == 0 && !d.dnsFallbackActive && !d.dnsFallbackDirty {
		return nil
	}
	if !active {
		var wfpErr, fbErr error
		if d.dnsGuardSession != 0 {
			closeFn := closeDNSGuardSession
			if d.closeDNSGuard != nil {
				closeFn = d.closeDNSGuard
			}
			wfpErr = closeFn(d.dnsGuardSession)
			if wfpErr == nil {
				d.dnsGuardSession = 0
			}
		}
		if d.dnsFallbackActive || d.dnsFallbackDirty {
			fbErr = d.cleanupFallbackDNSGuard()
		}
		return errors.Join(wfpErr, fbErr)
	}
	if d.dnsGuardSession == 0 {
		openFn := openDNSGuardSession
		if d.openDNSGuard != nil {
			openFn = d.openDNSGuard
		}
		session, err := openFn(uint64(d.luid))
		if err != nil {
			wfpErr := fmt.Errorf("install WFP exit DNS guard: %w", err)
			// Always reconcile interface-scoped Windows Firewall fallback against
			// the current physical adapter set (add new rules before removing old).
			if fbErr := d.reconcileFallbackDNSGuard(); fbErr != nil {
				return errors.Join(wfpErr, fbErr)
			}
			// Windows Firewall block rules cannot exempt AckTier's own process on
			// physical interfaces, so mark AllowsUnderlayDNS=false.
			return &DNSGuardDegradedError{Cause: wfpErr, AllowsUnderlayDNS: false}
		}
		d.dnsGuardSession = session
	}
	if d.dnsFallbackActive || d.dnsFallbackDirty {
		if fbErr := d.cleanupFallbackDNSGuard(); fbErr != nil {
			return fmt.Errorf("remove Windows Firewall fallback DNS guard: %w", fbErr)
		}
	}
	return nil
}

func buildDNSGuardSpecs(luidPtr *uint64, appID *fwpByteBlob) []dnsGuardFilterSpec {
	baseDNS := []fwpmFilterCondition0{
		{
			fieldKey:       fwpmConditionIPRemotePort,
			matchType:      fwpMatchEqual,
			conditionValue: fwpValue0{kind: fwpDataTypeUint16, value: 53},
		},
		{
			fieldKey:       fwpmConditionIPRemotePort,
			matchType:      fwpMatchEqual,
			conditionValue: fwpValue0{kind: fwpDataTypeUint16, value: 853},
		},
		{
			fieldKey:       fwpmConditionIPProtocol,
			matchType:      fwpMatchEqual,
			conditionValue: fwpValue0{kind: fwpDataTypeUint8, value: ipProtoUDP},
		},
		{
			fieldKey:       fwpmConditionIPProtocol,
			matchType:      fwpMatchEqual,
			conditionValue: fwpValue0{kind: fwpDataTypeUint8, value: ipProtoTCP},
		},
	}
	withExtra := func(extra fwpmFilterCondition0) []fwpmFilterCondition0 {
		out := make([]fwpmFilterCondition0, 0, len(baseDNS)+1)
		out = append(out, baseDNS...)
		out = append(out, extra)
		return out
	}

	// Interface-scoped DNS lookups (e.g. per-adapter WPAD or nslookup) bind via
	// IP_UNICAST_IF and bypass Wintun routes onto physical links. Permit only
	// loopback, the Wintun interface, and AckTier's own bootstrap underlay;
	// block all other outbound DNS and DoT connections on ports 53 and 853.
	specs := []dnsGuardFilterSpec{
		{
			name:   "AckTier permit loopback DNS",
			weight: dnsGuardWeightLoopback,
			action: fwpActionPermit,
			conditions: withExtra(fwpmFilterCondition0{
				fieldKey:       fwpmConditionFlags,
				matchType:      fwpMatchFlagsAllSet,
				conditionValue: fwpValue0{kind: fwpDataTypeUint32, value: fwpConditionFlagIsLoopback},
			}),
		},
		{
			name:   "AckTier permit tunnel DNS",
			weight: dnsGuardWeightTunnel,
			action: fwpActionPermit,
			conditions: withExtra(fwpmFilterCondition0{
				fieldKey:       fwpmConditionIPLocalInterface,
				matchType:      fwpMatchEqual,
				conditionValue: fwpValue0{kind: fwpDataTypeUint64, value: uintptr(unsafe.Pointer(luidPtr))},
			}),
		},
	}
	if appID != nil {
		specs = append(specs, dnsGuardFilterSpec{
			name:   "AckTier permit underlay bootstrap DNS",
			weight: dnsGuardWeightSelfApp,
			action: fwpActionPermit,
			conditions: withExtra(fwpmFilterCondition0{
				fieldKey:       fwpmConditionALEAppID,
				matchType:      fwpMatchEqual,
				conditionValue: fwpValue0{kind: fwpDataTypeByteBlob, value: uintptr(unsafe.Pointer(appID))},
			}),
		})
	}
	specs = append(specs, dnsGuardFilterSpec{
		name:       "AckTier block non-tunnel DNS and DoT",
		weight:     dnsGuardWeightBlock,
		action:     fwpActionBlock,
		conditions: baseDNS,
	})
	return specs
}

func openDNSGuardSession(ifLUID uint64) (uintptr, error) {
	layers := []windows.GUID{fwpmLayerALEAuthConnectV4, fwpmLayerALEAuthConnectV6}
	session, err := openWFPGuard("AckTier Exit DNS Guard", "Block non-tunnel outbound DNS and DoT", layers, func(appID *fwpByteBlob) []dnsGuardFilterSpec {
		specs := buildDNSGuardSpecs(&ifLUID, appID)
		specs[1].references = []any{&ifLUID}
		return specs
	})
	return session.handle, err
}

type wfpGuardSession struct {
	handle    uintptr
	filterIDs []uint64
}

func openWFPGuard(name, desc string, layers []windows.GUID, build func(*fwpByteBlob) []dnsGuardFilterSpec) (wfpGuardSession, error) {
	exe, err := os.Executable()
	if err != nil {
		return wfpGuardSession{}, err
	}
	exe16, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return wfpGuardSession{}, err
	}
	var appID *fwpByteBlob
	if err := wfpCall(procFwpmGetAppIdFromFileName0, uintptr(unsafe.Pointer(exe16)), uintptr(unsafe.Pointer(&appID))); err != nil {
		return wfpGuardSession{}, fmt.Errorf("FwpmGetAppIdFromFileName0: %w", err)
	}
	defer func() {
		_, _, _ = syscall.SyscallN(procFwpmFreeMemory0.Addr(), uintptr(unsafe.Pointer(&appID)))
	}()

	sessDisp, err := newWFPDisplayData(name, desc)
	if err != nil {
		return wfpGuardSession{}, err
	}
	sessCfg := fwpmSession0{
		displayData:          sessDisp,
		flags:                fwpmSessionFlagDynamic,
		txnWaitTimeoutInMSec: windows.INFINITE,
	}
	var session uintptr
	if err := wfpCall(procFwpmEngineOpen0, 0, rpcCAuthnWinNT, 0, uintptr(unsafe.Pointer(&sessCfg)), uintptr(unsafe.Pointer(&session))); err != nil {
		return wfpGuardSession{}, fmt.Errorf("FwpmEngineOpen0: %w", err)
	}
	runtime.KeepAlive(&sessCfg)

	ids, err := installWFPGuardFilters(session, name, desc, layers, build(appID))
	if err != nil {
		return wfpGuardSession{}, errors.Join(err, closeDNSGuardSession(session))
	}
	return wfpGuardSession{handle: session, filterIDs: ids}, nil
}

func installWFPGuardFilters(session uintptr, name, desc string, defaultLayers []windows.GUID, specs []dnsGuardFilterSpec) ([]uint64, error) {
	if err := wfpCall(procFwpmTransactionBegin0, session, 0); err != nil {
		return nil, fmt.Errorf("FwpmTransactionBegin0: %w", err)
	}
	abort := func(cause error) ([]uint64, error) {
		_ = wfpCall(procFwpmTransactionAbort0, session)
		return nil, cause
	}

	providerKey, err := windows.GenerateGUID()
	if err != nil {
		return abort(err)
	}
	subLayerKey, err := windows.GenerateGUID()
	if err != nil {
		return abort(err)
	}
	provDisp, err := newWFPDisplayData("AckTier", desc)
	if err != nil {
		return abort(err)
	}
	provider := fwpmProvider0{providerKey: providerKey, displayData: provDisp}
	if err := wfpCall(procFwpmProviderAdd0, session, uintptr(unsafe.Pointer(&provider)), 0); err != nil {
		return abort(fmt.Errorf("FwpmProviderAdd0: %w", err))
	}

	subDisp, err := newWFPDisplayData(name, desc)
	if err != nil {
		return abort(err)
	}
	sublayer := fwpmSublayer0{
		subLayerKey: subLayerKey,
		displayData: subDisp,
		providerKey: &providerKey,
		weight:      ^uint16(0),
	}
	if err := wfpCall(procFwpmSubLayerAdd0, session, uintptr(unsafe.Pointer(&sublayer)), 0); err != nil {
		return abort(fmt.Errorf("FwpmSubLayerAdd0: %w", err))
	}

	var ids []uint64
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
				providerKey:         &providerKey,
				layerKey:            layer,
				subLayerKey:         subLayerKey,
				weight:              fwpValue0{kind: fwpDataTypeUint8, value: uintptr(spec.weight)},
				numFilterConditions: uint32(len(spec.conditions)),
				filterCondition:     unsafe.SliceData(spec.conditions),
				action:              fwpmAction0{kind: spec.action},
			}
			if err := wfpCall(procFwpmFilterAdd0, session, uintptr(unsafe.Pointer(&filter)), 0, uintptr(unsafe.Pointer(&filterID))); err != nil {
				return abort(fmt.Errorf("FwpmFilterAdd0(%s): %w", spec.name, err))
			}
			ids = append(ids, filterID)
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
	return ids, nil
}

func closeDNSGuardSession(session uintptr) error {
	if session == 0 {
		return nil
	}
	if err := wfpCall(procFwpmEngineClose0, session); err != nil {
		return fmt.Errorf("FwpmEngineClose0: %w", err)
	}
	return nil
}

func newWFPDisplayData(name, desc string) (fwpmDisplayData0, error) {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return fwpmDisplayData0{}, err
	}
	d, err := windows.UTF16PtrFromString(desc)
	if err != nil {
		return fwpmDisplayData0{}, err
	}
	return fwpmDisplayData0{name: n, description: d}, nil
}

func wfpCall(proc *windows.LazyProc, args ...uintptr) error {
	if err := proc.Find(); err != nil {
		return err
	}
	r1, _, _ := syscall.SyscallN(proc.Addr(), args...)
	if r1 != 0 {
		return syscall.Errno(r1)
	}
	return nil
}
