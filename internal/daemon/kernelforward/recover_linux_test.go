package kernelforward

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/linuxnet"
	"github.com/ackwrap/acktier/internal/daemon/tun"
)

func TestRecoverStaleForwardingNative(t *testing.T) {
	if os.Getenv("ACKTIER_TEST_LINUX_NETNS") != "1" {
		t.Skip("requires an isolated Linux network namespace")
	}
	dev, err := tun.CreateOSDevice("ack-recovery", 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	const path = "/proc/sys/net/ipv4/ip_forward"
	baseline, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(baseline)) != "0" {
		t.Fatal("isolated recovery test expects forwarding disabled before setup")
	}
	lock, err := linuxnet.Lock("kernel-egress")
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	defer os.WriteFile(path, baseline, 0)
	crashed := &forwarder{lock: lock}
	if err := crashed.sysctl(path, "1"); err != nil {
		t.Fatal(err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	err = RecoverStale(dev)
	if err != nil && !strings.Contains(err.Error(), "nft is required") {
		t.Fatal(err)
	}
	current, err := os.ReadFile(path)
	if err != nil || strings.TrimSpace(string(current)) != "0" {
		t.Fatalf("stale forwarding survived startup: %q (%v)", current, err)
	}
	if _, err := os.Stat(lock.Name() + ".sysctls.json"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("restored journal was retained: %v", err)
	}
}

func TestCrashJournalRestoredWithoutStartingKernelGateway(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	lock, err := os.Create(filepath.Join(t.TempDir(), "kernel-egress.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	const ipv4 = "/proc/sys/net/ipv4/ip_forward"
	const ipv6 = "/proc/sys/net/ipv6/conf/all/forwarding"
	values := map[string]string{ipv4: "1", ipv6: "1"}
	f := &forwarder{
		lock: lock,
		readSysctlFn: func(path string) ([]byte, error) {
			return []byte(values[path]), nil
		},
		writeSysctlFn: func(path string, value []byte) error {
			values[path] = strings.TrimSpace(string(value))
			return nil
		},
	}
	if err := f.saveSysctls([]sysctlChange{{ipv4, "0", "1"}, {ipv6, "0", "1"}}); err != nil {
		t.Fatal(err)
	}
	if err := f.recoverLocked(); err == nil {
		t.Fatal("missing firewall tools must be reported")
	}
	if err := f.stop(); err != nil {
		t.Fatal(err)
	}
	if f.dev != nil || f.Active() || values[ipv4] != "0" || values[ipv6] != "0" {
		t.Fatalf("did not restore the baseline without starting a gateway: %v", values)
	}
	if _, err := os.Stat(lock.Name() + ".sysctls.json"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("restored journal was retained: %v", err)
	}
}
