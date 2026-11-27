//go:build windows && (386 || arm)

package tun

import "golang.org/x/sys/windows"

const (
	fwpByteBlobSize        = 8
	fwpByteBlobDataOffset  = 4
	fwpValue0Size          = 8
	fwpValue0ValueOffset   = 4
	fwpmDisplayData0Size   = 8
	fwpmDisplayDescOffset  = 4
	fwpmAction0Size        = 20
	fwpmActionTypeOffset   = 4
	fwpmCondition0Size     = 28
	fwpmCondMatchOffset    = 16
	fwpmCondValueOffset    = 20
	fwpmProvider0Size      = 40
	fwpmProviderDispOffset = 16
	fwpmSublayer0Size      = 44
	fwpmSublayerDispOffset = 16
	fwpmSublayerKeyOffset  = 28
	fwpmSublayerWtOffset   = 40
	fwpmSession0Size       = 48
	fwpmSessionDispOffset  = 16
	fwpmSessionFlagsOffset = 24
	fwpmSessionWaitOffset  = 28
	fwpmFilter0Size        = 152
	fwpmFilterDispOffset   = 16
	fwpmFilterFlagsOffset  = 24
	fwpmFilterProvOffset   = 28
	fwpmFilterLayerOffset  = 40
	fwpmFilterSubOffset    = 56
	fwpmFilterWeightOffset = 72
	fwpmFilterNumOffset    = 80
	fwpmFilterCondOffset   = 84
	fwpmFilterActionOffset = 88
	fwpmFilterIDOffset     = 136
)

type fwpmFilter0 struct {
	filterKey           windows.GUID
	displayData         fwpmDisplayData0
	flags               uint32
	providerKey         *windows.GUID
	providerData        fwpByteBlob
	layerKey            windows.GUID
	subLayerKey         windows.GUID
	weight              fwpValue0
	numFilterConditions uint32
	filterCondition     *fwpmFilterCondition0
	action              fwpmAction0
	_                   [4]byte
	providerContextKey  windows.GUID
	reserved            *windows.GUID
	_                   [4]byte
	filterID            uint64
	effectiveWeight     fwpValue0
}
