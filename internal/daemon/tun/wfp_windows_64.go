//go:build windows && (amd64 || arm64)

package tun

import "golang.org/x/sys/windows"

const (
	fwpByteBlobSize        = 16
	fwpByteBlobDataOffset  = 8
	fwpValue0Size          = 16
	fwpValue0ValueOffset   = 8
	fwpmDisplayData0Size   = 16
	fwpmDisplayDescOffset  = 8
	fwpmAction0Size        = 20
	fwpmActionTypeOffset   = 4
	fwpmCondition0Size     = 40
	fwpmCondMatchOffset    = 16
	fwpmCondValueOffset    = 24
	fwpmProvider0Size      = 64
	fwpmProviderDispOffset = 16
	fwpmSublayer0Size      = 72
	fwpmSublayerDispOffset = 16
	fwpmSublayerKeyOffset  = 40
	fwpmSublayerWtOffset   = 64
	fwpmSession0Size       = 72
	fwpmSessionDispOffset  = 16
	fwpmSessionFlagsOffset = 32
	fwpmSessionWaitOffset  = 36
	fwpmFilter0Size        = 200
	fwpmFilterDispOffset   = 16
	fwpmFilterFlagsOffset  = 32
	fwpmFilterProvOffset   = 40
	fwpmFilterLayerOffset  = 64
	fwpmFilterSubOffset    = 80
	fwpmFilterWeightOffset = 96
	fwpmFilterNumOffset    = 112
	fwpmFilterCondOffset   = 120
	fwpmFilterActionOffset = 128
	fwpmFilterIDOffset     = 176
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
	filterID            uint64
	effectiveWeight     fwpValue0
}
