package tun

import "testing"

func TestInterfaceNameOrDefault(t *testing.T) {
	if got := interfaceNameOrDefault(""); got != "acktier" {
		t.Errorf("default system TUN name = %q, want acktier", got)
	}
	const custom = "acktier-lab"
	if got := interfaceNameOrDefault(custom); got != custom {
		t.Errorf("custom system TUN name = %q, want %q", got, custom)
	}
}

func TestBorrowedPacketsRequireDeviceOptIn(t *testing.T) {
	device := NewMemoryDevice("receive-buffer", DefaultMTU)
	defer device.Close()
	if !AcceptsBorrowedPackets(device) {
		t.Fatal("memory device should accept borrowed packets")
	}
	wrapper := &struct{ *MemoryDevice }{device}
	if AcceptsBorrowedPackets(wrapper) {
		t.Fatal("wrapper inherited the embedded device's buffer ownership contract")
	}
}
