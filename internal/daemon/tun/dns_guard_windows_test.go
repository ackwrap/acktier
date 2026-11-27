//go:build windows

package tun

import (
	"errors"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestWFPStructLayouts(t *testing.T) {
	check := func(name string, got, want uintptr) {
		t.Helper()
		if got != want {
			t.Fatalf("%s = %d, want %d", name, got, want)
		}
	}

	check("FWP_UINT8", uintptr(fwpDataTypeUint8), 1)
	check("FWP_UINT16", uintptr(fwpDataTypeUint16), 2)
	check("FWP_UINT32", uintptr(fwpDataTypeUint32), 3)
	check("FWP_UINT64", uintptr(fwpDataTypeUint64), 4)
	check("FWP_BYTE_BLOB_TYPE", uintptr(fwpDataTypeByteBlob), 12)
	check("FWP_MATCH_EQUAL", uintptr(fwpMatchEqual), 0)
	check("FWP_MATCH_FLAGS_ALL_SET", uintptr(fwpMatchFlagsAllSet), 6)

	check("fwpByteBlob size", unsafe.Sizeof(fwpByteBlob{}), fwpByteBlobSize)
	check("fwpByteBlob.data", unsafe.Offsetof(fwpByteBlob{}.data), fwpByteBlobDataOffset)

	check("fwpValue0 size", unsafe.Sizeof(fwpValue0{}), fwpValue0Size)
	check("fwpValue0.value", unsafe.Offsetof(fwpValue0{}.value), fwpValue0ValueOffset)

	check("fwpmDisplayData0 size", unsafe.Sizeof(fwpmDisplayData0{}), fwpmDisplayData0Size)
	check("fwpmDisplayData0.description", unsafe.Offsetof(fwpmDisplayData0{}.description), fwpmDisplayDescOffset)

	check("fwpmAction0 size", unsafe.Sizeof(fwpmAction0{}), fwpmAction0Size)
	check("fwpmAction0.filterType", unsafe.Offsetof(fwpmAction0{}.filterType), fwpmActionTypeOffset)

	check("fwpmFilterCondition0 size", unsafe.Sizeof(fwpmFilterCondition0{}), fwpmCondition0Size)
	check("fwpmFilterCondition0.matchType", unsafe.Offsetof(fwpmFilterCondition0{}.matchType), fwpmCondMatchOffset)
	check("fwpmFilterCondition0.conditionValue", unsafe.Offsetof(fwpmFilterCondition0{}.conditionValue), fwpmCondValueOffset)

	check("fwpmProvider0 size", unsafe.Sizeof(fwpmProvider0{}), fwpmProvider0Size)
	check("fwpmProvider0.displayData", unsafe.Offsetof(fwpmProvider0{}.displayData), fwpmProviderDispOffset)

	check("fwpmSublayer0 size", unsafe.Sizeof(fwpmSublayer0{}), fwpmSublayer0Size)
	check("fwpmSublayer0.displayData", unsafe.Offsetof(fwpmSublayer0{}.displayData), fwpmSublayerDispOffset)
	check("fwpmSublayer0.providerKey", unsafe.Offsetof(fwpmSublayer0{}.providerKey), fwpmSublayerKeyOffset)
	check("fwpmSublayer0.weight", unsafe.Offsetof(fwpmSublayer0{}.weight), fwpmSublayerWtOffset)

	check("fwpmSession0 size", unsafe.Sizeof(fwpmSession0{}), fwpmSession0Size)
	check("fwpmSession0.displayData", unsafe.Offsetof(fwpmSession0{}.displayData), fwpmSessionDispOffset)
	check("fwpmSession0.flags", unsafe.Offsetof(fwpmSession0{}.flags), fwpmSessionFlagsOffset)
	check("fwpmSession0.txnWaitTimeoutInMSec", unsafe.Offsetof(fwpmSession0{}.txnWaitTimeoutInMSec), fwpmSessionWaitOffset)

	check("fwpmFilter0 size", unsafe.Sizeof(fwpmFilter0{}), fwpmFilter0Size)
	check("fwpmFilter0.displayData", unsafe.Offsetof(fwpmFilter0{}.displayData), fwpmFilterDispOffset)
	check("fwpmFilter0.flags", unsafe.Offsetof(fwpmFilter0{}.flags), fwpmFilterFlagsOffset)
	check("fwpmFilter0.providerKey", unsafe.Offsetof(fwpmFilter0{}.providerKey), fwpmFilterProvOffset)
	check("fwpmFilter0.layerKey", unsafe.Offsetof(fwpmFilter0{}.layerKey), fwpmFilterLayerOffset)
	check("fwpmFilter0.subLayerKey", unsafe.Offsetof(fwpmFilter0{}.subLayerKey), fwpmFilterSubOffset)
	check("fwpmFilter0.weight", unsafe.Offsetof(fwpmFilter0{}.weight), fwpmFilterWeightOffset)
	check("fwpmFilter0.numFilterConditions", unsafe.Offsetof(fwpmFilter0{}.numFilterConditions), fwpmFilterNumOffset)
	check("fwpmFilter0.filterCondition", unsafe.Offsetof(fwpmFilter0{}.filterCondition), fwpmFilterCondOffset)
	check("fwpmFilter0.action", unsafe.Offsetof(fwpmFilter0{}.action), fwpmFilterActionOffset)
	check("fwpmFilter0.filterID", unsafe.Offsetof(fwpmFilter0{}.filterID), fwpmFilterIDOffset)
}

func TestBuildDNSGuardSpecs(t *testing.T) {
	luid := uint64(0x6000001000000)
	blob := fwpByteBlob{size: 4}
	specs := buildDNSGuardSpecs(&luid, &blob)
	if len(specs) != 4 {
		t.Fatalf("len(specs) = %d, want 4", len(specs))
	}
	for i := 0; i < len(specs)-1; i++ {
		if specs[i].action != fwpActionPermit {
			t.Fatalf("spec[%d] (%s) action = %#x, want PERMIT", i, specs[i].name, specs[i].action)
		}
		if specs[i].weight <= specs[len(specs)-1].weight {
			t.Fatalf("permit spec %q weight %d must exceed block weight %d",
				specs[i].name, specs[i].weight, specs[len(specs)-1].weight)
		}
		if len(specs[i].conditions) != 5 {
			t.Fatalf("permit spec %q conditions = %d, want 5", specs[i].name, len(specs[i].conditions))
		}
	}
	block := specs[len(specs)-1]
	if block.action != fwpActionBlock || len(block.conditions) != 4 {
		t.Fatalf("unexpected block spec: %+v", block)
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe16, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		t.Fatal(err)
	}
	var appID *fwpByteBlob
	if err := wfpCall(procFwpmGetAppIdFromFileName0, uintptr(unsafe.Pointer(exe16)), uintptr(unsafe.Pointer(&appID))); err != nil {
		t.Fatalf("FwpmGetAppIdFromFileName0: %v", err)
	}
	defer func() {
		_, _, _ = syscall.SyscallN(procFwpmFreeMemory0.Addr(), uintptr(unsafe.Pointer(&appID)))
	}()
	if appID == nil || appID.size == 0 || appID.data == nil {
		t.Fatalf("unexpected empty WFP appID blob: %+v", appID)
	}
}

func TestWindowsDNSGuardSyncLifecycle(t *testing.T) {
	opens, closes := 0, 0
	dev := &windowsTUN{
		luid: 42,
		openDNSGuard: func(got uint64) (uintptr, error) {
			if got != 42 {
				t.Fatalf("luid = %d, want 42", got)
			}
			opens++
			return uintptr(100 + opens), nil
		},
		closeDNSGuard: func(session uintptr) error {
			if session != 101 {
				t.Fatalf("closed session = %d, want 101", session)
			}
			closes++
			return nil
		},
	}

	if err := dev.syncDNSGuard(false); err != nil || opens != 0 || closes != 0 {
		t.Fatalf("inactive no-op: err=%v opens=%d closes=%d", err, opens, closes)
	}
	if err := dev.syncDNSGuard(true); err != nil || opens != 1 || dev.dnsGuardSession != 101 {
		t.Fatalf("enable guard: err=%v opens=%d session=%d", err, opens, dev.dnsGuardSession)
	}
	if err := dev.syncDNSGuard(true); err != nil || opens != 1 {
		t.Fatalf("idempotent enable: err=%v opens=%d", err, opens)
	}
	if err := dev.syncDNSGuard(false); err != nil || closes != 1 || dev.dnsGuardSession != 0 {
		t.Fatalf("disable guard: err=%v closes=%d session=%d", err, closes, dev.dnsGuardSession)
	}

	wantErr := errors.New("BFE unavailable")
	dev.openDNSGuard = func(uint64) (uintptr, error) { return 0, wantErr }
	if err := dev.SyncNetwork(RoutePlan{Exit: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}}); !errors.Is(err, wantErr) {
		t.Fatalf("SyncNetwork with failing guard = %v, want %v", err, wantErr)
	}
}
