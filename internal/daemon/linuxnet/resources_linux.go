package linuxnet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

var ErrForeignTable = errors.New("nftables table is owned by a different configuration")

const (
	KernelReturnTable    = "52391"
	KernelReturnMark     = 0x80000
	KernelReturnPriority = "10519"
)

func KernelReturnRule() []string {
	mark := fmt.Sprintf("%#x/%#x", KernelReturnMark, KernelReturnMark)
	return []string{"pref", KernelReturnPriority, "fwmark", mark, "lookup", KernelReturnTable}
}

// Lock serializes owners of fixed routing/firewall resources in a network
// namespace. The kernel releases the lock even after an abnormal exit.
func Lock(resource string) (*os.File, error) {
	var ns unix.Stat_t
	if err := unix.Stat("/proc/self/ns/net", &ns); err != nil {
		return nil, err
	}
	name := fmt.Sprintf("%s-%x-%x.lock", resource, ns.Dev, ns.Ino)
	return lockRuntimeFile("/run/acktier", name)
}

func lockRuntimeFile(dir, name string) (*os.File, error) {
	// The service's LocalAPI socket also lives here. Users may traverse the
	// directory, but only its owner may create or replace recovery files.
	if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	uid := uint32(os.Geteuid())
	var info unix.Stat_t
	if err := unix.Lstat(dir, &info); err != nil {
		return nil, err
	}
	if info.Mode&unix.S_IFMT != unix.S_IFDIR || info.Uid != uid || info.Mode&0o022 != 0 {
		return nil, fmt.Errorf("AckTier runtime directory %s must be writable only by its owner", dir)
	}

	path := filepath.Join(dir, name)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Fstat(int(f.Fd()), &info); err != nil {
		_ = f.Close()
		return nil, err
	}
	if info.Mode&unix.S_IFMT != unix.S_IFREG || info.Uid != uid || info.Mode&0o077 != 0 {
		_ = f.Close()
		return nil, fmt.Errorf("AckTier runtime lock %s must be a private file owned by the daemon user", path)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("lock AckTier resources at %s: %w", path, err)
	}
	return f, nil
}

func Command(input, program string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Env = append(cmd.Environ(), "LC_ALL=C")
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		return "", fmt.Errorf("%s %s: %w: %s", program, strings.Join(args, " "), err, text)
	}
	return text, nil
}

func Missing(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "No such process") ||
		strings.Contains(err.Error(), "No such file or directory") || strings.Contains(err.Error(), "Cannot find device") ||
		strings.Contains(err.Error(), "FIB table does not exist"))
}

// ExistingRule recognizes a single exact AckTier rule. More specific selectors
// or additional rules at that priority belong to other configuration.
func ExistingRule(family string, spec []string) (bool, error) {
	return existingRule(family, spec, Command)
}

func existingRule(family string, spec []string, command func(string, string, ...string) (string, error)) (bool, error) {
	all, err := command("", "ip", family, "rule", "show", "pref", spec[1])
	if err != nil || all == "" {
		return false, err
	}
	selector := spec
	action := slices.Index(spec, "unreachable")
	if action >= 0 {
		// ip rule show accepts selectors, but not a bare unreachable action.
		selector = slices.Delete(slices.Clone(spec), action, action+1)
	}
	matching, err := command("", "ip", append([]string{family, "rule", "show"}, selector...)...)
	if err != nil {
		return false, err
	}
	fields := strings.Fields(all)
	from := 1
	if spec[2] == "not" {
		from = 2
	}
	if all != matching || strings.Contains(all, "\n") || len(fields) != len(spec)+1 ||
		fields[from] != "from" || fields[from+1] != "all" || (fields[1] == "not") != (from == 2) ||
		(action >= 0 && !slices.Contains(fields, "unreachable")) {
		return false, fmt.Errorf("%s routing rule priority %s is in use by a different rule", family, spec[1])
	}
	return true, nil
}

// OwnedTable accepts AckTier's marker or the exact chain layout and mark
// used by versions that did not label their table.
func OwnedTable(nft, name, owner, legacyMark string, legacyChains ...string) (bool, error) {
	text, err := Command("", nft, "-j", "list", "table", "inet", name)
	if err != nil {
		if Missing(err) && !errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	var output struct {
		Nftables []struct {
			Table struct {
				Name    string
				Comment string
			}
			Chain struct{ Name string }
		}
	}
	if err := json.Unmarshal([]byte(text), &output); err != nil {
		return false, err
	}
	var chains []string
	var found bool
	for _, obj := range output.Nftables {
		if obj.Table.Name == name {
			found = true
			if obj.Table.Comment == owner {
				return true, nil
			}
			if obj.Table.Comment != "" {
				return false, fmt.Errorf("%s: %w", name, ErrForeignTable)
			}
		}
		if obj.Chain.Name != "" {
			chains = append(chains, obj.Chain.Name)
		}
	}
	slices.Sort(chains)
	if found && slices.Equal(chains, legacyChains) && strings.Contains(text, legacyMark) {
		return true, nil
	}
	return false, fmt.Errorf("%s: %w", name, ErrForeignTable)
}
