package tun

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const (
	fwpDataTypeV4AddrMask = 0x100
	fwpDataTypeV6AddrMask = 0x101
	fwpSessionAborted     = syscall.Errno(0x80320010)
)

var (
	fwpmLayerALEAuthRecvAcceptV4 = windows.GUID{
		Data1: 0xe1cd9fe7, Data2: 0xf4b5, Data3: 0x4273,
		Data4: [8]byte{0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50},
	}
	fwpmLayerALEAuthRecvAcceptV6 = windows.GUID{
		Data1: 0xa3b42c97, Data2: 0x9f04, Data3: 0x4672,
		Data4: [8]byte{0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f},
	}
	fwpmConditionIPRemoteAddress = windows.GUID{
		Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8,
		Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45},
	}
	fwpmConditionIPLocalPort = windows.GUID{
		Data1: 0x0c1ba1af, Data2: 0x5765, Data3: 0x453f,
		Data4: [8]byte{0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b},
	}
	procFwpmFilterGetByID0 = fwpuclntDLL.NewProc("FwpmFilterGetById0")
)

type windowsExitLAN struct {
	prefix netip.Prefix
	luid   uint64
}

func (d *windowsTUN) windowsExitLANs(plan RoutePlan) ([]windowsExitLAN, error) {
	resolve := d.exitLANLUIDFn
	if resolve == nil {
		resolve = winipcfg.LUIDFromIndex
	}
	var allowed []windowsExitLAN
	for _, route := range exitLANPaths(plan) {
		p := route.Prefix
		luid, err := resolve(uint32(route.Interface))
		if err != nil {
			return nil, fmt.Errorf("resolve LAN interface for %s: %w", p, err)
		}
		if plan.BlockL2Outbound && p.Addr().Is4() && p.Bits() <= 30 {
			// Exclude directed IPv4 subnet broadcast (e.g. 192.168.1.255/32) when L2 outbound is blocked.
			for _, part := range prefixOutside(p, []netip.Prefix{subnetBroadcastV4(p)}) {
				allowed = append(allowed, windowsExitLAN{part, uint64(luid)})
			}
			continue
		}
		allowed = append(allowed, windowsExitLAN{p, uint64(luid)})
	}
	if plan.BlockDirectBypass && plan.AllowLAN {
		v4, v6 := strictExitBypassPrefixes(plan)
		for _, p := range append(v4, v6...) {
			allowed = append(allowed, windowsExitLAN{prefix: p})
		}
	}
	slices.SortFunc(allowed, func(a, b windowsExitLAN) int {
		return cmp.Or(a.prefix.Addr().Compare(b.prefix.Addr()), cmp.Compare(a.prefix.Bits(), b.prefix.Bits()), cmp.Compare(a.luid, b.luid))
	})
	return slices.Compact(allowed), nil
}

func (d *windowsTUN) syncExitGuard(plan RoutePlan) error {
	closeSession := d.closeExitGuardFn
	if closeSession == nil {
		closeSession = closeDNSGuardSession
	}
	retire := func(session *uintptr) error {
		if *session == 0 {
			return nil
		}
		err := closeSession(*session)
		if err == nil || errors.Is(err, windows.ERROR_INVALID_HANDLE) || errors.Is(err, fwpSessionAborted) {
			*session = 0
			return nil
		}
		return err
	}
	if !plan.Exit {
		err := errors.Join(retire(&d.exitGuard.handle), retire(&d.retiredExitGuard))
		if d.exitGuard.handle == 0 {
			d.exitGuard, d.exitGuardLANs = wfpGuardSession{}, nil
		}
		if !plan.PreserveKillSwitch {
			err = errors.Join(err, d.syncPersistentKillSwitch(plan, nil))
		}
		return err
	}
	allowed, err := d.windowsExitLANs(plan)
	if err != nil {
		return err
	}
	if err := d.syncPersistentKillSwitch(plan, allowed); err != nil {
		return err
	}
	probe := d.probeExitGuardFn
	if probe == nil {
		probe = verifyWFPGuard
	}
	if err := retire(&d.retiredExitGuard); err != nil {
		return err
	}
	if d.exitGuard.handle != 0 && slices.Equal(d.exitGuardLANs, allowed) && probe(d.exitGuard) == nil {
		return nil
	}
	openGuard := d.openExitGuardFn
	if openGuard == nil {
		openGuard = openWindowsExitGuard
	}
	next, err := openGuard(uint64(d.luid), allowed)
	if err != nil {
		return err
	}
	// Leave old protection active until the replacement is committed.
	d.retiredExitGuard = d.exitGuard.handle
	d.exitGuard, d.exitGuardLANs = next, allowed
	return retire(&d.retiredExitGuard)
}

func verifyWFPGuard(session wfpGuardSession) error {
	if session.handle == 0 || len(session.filterIDs) == 0 {
		return errors.New("missing WFP exit guard")
	}
	for _, id := range session.filterIDs {
		var filter *fwpmFilter0
		if err := wfpGetFilterByID(session.handle, id, &filter); err != nil {
			return fmt.Errorf("verify WFP filter %d: %w", id, err)
		}
		if filter == nil {
			return fmt.Errorf("verify WFP filter %d: missing record", id)
		}
		_, _, _ = syscall.SyscallN(procFwpmFreeMemory0.Addr(), uintptr(unsafe.Pointer(&filter)))
	}
	return nil
}

func wfpGetFilterByID(session uintptr, id uint64, filter **fwpmFilter0) error {
	p := uintptr(unsafe.Pointer(filter))
	var err error
	if unsafe.Sizeof(session) == 4 {
		err = wfpCall(procFwpmFilterGetByID0, session, uintptr(uint32(id)), uintptr(id>>32), p)
	} else {
		err = wfpCall(procFwpmFilterGetByID0, session, uintptr(id), p)
	}
	runtime.KeepAlive(filter)
	return err
}

func openWindowsExitGuard(luid uint64, allowed []windowsExitLAN) (wfpGuardSession, error) {
	layers := []windows.GUID{fwpmLayerALEAuthConnectV4, fwpmLayerALEAuthConnectV6, fwpmLayerALEAuthRecvAcceptV4, fwpmLayerALEAuthRecvAcceptV6}
	return openWFPGuard("AckTier Exit Traffic Guard", "Block traffic outside the selected tunnel and explicit exceptions", layers, func(app *fwpByteBlob) []dnsGuardFilterSpec {
		return buildWindowsExitGuard(luid, app, allowed)
	})
}

func buildWindowsExitGuard(luid uint64, app *fwpByteBlob, allowed []windowsExitLAN) []dnsGuardFilterSpec {
	v4 := []windows.GUID{fwpmLayerALEAuthConnectV4, fwpmLayerALEAuthRecvAcceptV4}
	v6 := []windows.GUID{fwpmLayerALEAuthConnectV6, fwpmLayerALEAuthRecvAcceptV6}
	permit := func(name string, layers []windows.GUID, conditions ...fwpmFilterCondition0) dnsGuardFilterSpec {
		return dnsGuardFilterSpec{name: name, action: fwpActionPermit, weight: 15, layers: layers, conditions: conditions}
	}
	equal := func(key windows.GUID, kind uint, value uintptr) fwpmFilterCondition0 {
		return fwpmFilterCondition0{fieldKey: key, matchType: fwpMatchEqual, conditionValue: fwpValue0{kind: kind, value: value}}
	}
	loopback := equal(fwpmConditionFlags, fwpDataTypeUint32, fwpConditionFlagIsLoopback)
	loopback.matchType = fwpMatchFlagsAllSet
	tunnel := permit("AckTier permit exit tunnel", nil, equal(fwpmConditionIPLocalInterface, fwpDataTypeUint64, uintptr(unsafe.Pointer(&luid))))
	tunnel.references = []any{&luid}
	specs := []dnsGuardFilterSpec{permit("AckTier permit loopback", nil, loopback), tunnel}
	if app != nil {
		specs = append(specs, permit("AckTier permit underlay application", nil, equal(fwpmConditionALEAppID, fwpDataTypeByteBlob, uintptr(unsafe.Pointer(app)))))
	}
	udp := equal(fwpmConditionIPProtocol, fwpDataTypeUint8, ipProtoUDP)
	specs = append(specs, permit("AckTier permit DHCPv4", v4, udp,
		equal(fwpmConditionIPLocalPort, fwpDataTypeUint16, 68), equal(fwpmConditionIPRemotePort, fwpDataTypeUint16, 67)))
	for _, prefix := range []string{"fe80::/10", "ff02::1:2/128", "ff05::1:3/128"} {
		addr, ref := wfpRemotePrefix(netip.MustParsePrefix(prefix))
		dhcp := permit("AckTier permit DHCPv6", v6, udp, addr,
			equal(fwpmConditionIPLocalPort, fwpDataTypeUint16, 546), equal(fwpmConditionIPRemotePort, fwpDataTypeUint16, 547))
		dhcp.references = []any{ref}
		specs = append(specs, dhcp)
	}
	for _, kind := range []uintptr{133, 134, 135, 136} {
		specs = append(specs, permit("AckTier permit IPv6 neighbor discovery", v6,
			equal(fwpmConditionIPProtocol, fwpDataTypeUint8, 58),
			equal(fwpmConditionIPLocalPort, fwpDataTypeUint16, kind),
			equal(fwpmConditionIPRemotePort, fwpDataTypeUint16, 0)))
	}
	for _, lan := range allowed {
		layers := v4
		if lan.prefix.Addr().Is6() {
			layers = v6
		}
		addr, ref := wfpRemotePrefix(lan.prefix)
		if lan.luid != 0 {
			iface := lan.luid
			spec := permit("AckTier permit local LAN "+lan.prefix.String(), layers,
				equal(fwpmConditionIPLocalInterface, fwpDataTypeUint64, uintptr(unsafe.Pointer(&iface))), addr)
			spec.references = []any{&iface, ref}
			specs = append(specs, spec)
		} else {
			spec := permit("AckTier permit local/private "+lan.prefix.String(), layers, addr)
			spec.references = []any{ref}
			specs = append(specs, spec)
		}
	}
	return append(specs, dnsGuardFilterSpec{name: "AckTier block non-exit traffic", action: fwpActionBlock})
}

func wfpRemotePrefix(prefix netip.Prefix) (fwpmFilterCondition0, any) {
	var condition fwpmFilterCondition0
	condition.fieldKey = fwpmConditionIPRemoteAddress
	addr := prefix.Masked().Addr()
	if addr.Is4() {
		ip := addr.As4()
		mask := &[2]uint32{binary.BigEndian.Uint32(ip[:]), ^uint32(0) << (32 - prefix.Bits())}
		condition.conditionValue = fwpValue0{kind: fwpDataTypeV4AddrMask, value: uintptr(unsafe.Pointer(mask))}
		return condition, mask
	}
	mask := &struct {
		addr [16]byte
		bits uint8
	}{addr.As16(), uint8(prefix.Bits())}
	condition.conditionValue = fwpValue0{kind: fwpDataTypeV6AddrMask, value: uintptr(unsafe.Pointer(mask))}
	return condition, mask
}
