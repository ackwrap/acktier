package tun

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/ackwrap/acktier/internal/daemon/linuxnet"
)

// PreflightExit checks both policy databases before a new system exit is
// selected. Keep the check in SyncNetwork too: rules may change between the
// initial check and installation of the fail-closed policy.
func (*linuxTUN) PreflightExit(resuming bool) error {
	// During a core restart the old policy rules may already be gone. Its
	// transition table still protects the handoff until the new TUN is ready.
	tables, _ := linuxnet.Command("", "nft", "list", "tables")
	activeProxy := false
	for _, line := range strings.Split(tables, "\n") {
		switch strings.TrimSpace(line) {
		case "table inet ackwrap_transition":
			return fmt.Errorf("Ackwrap TUN transition is in progress")
		case "table inet sing-box":
			activeProxy = true
		}
	}
	// Preserve fail-closed recovery for saved exits on systems without a
	// competing proxy, including hosts that only have iptables.
	if resuming && !activeProxy {
		return nil
	}
	if err := checkExitRuleOrder("-4"); err != nil {
		return err
	}
	if !ipv6StackUnavailable() {
		return checkExitRuleOrder("-6")
	}
	return nil
}

func checkExitRuleOrder(family string) error {
	out, err := linuxnet.Command("", "ip", "-j", "-N", family, "rule", "show")
	if err != nil {
		return err
	}
	return validateExitRuleOrder(family, out)
}

func validateExitRuleOrder(family, out string) error {
	var rules []map[string]json.RawMessage
	if err := json.Unmarshal([]byte(out), &rules); err != nil || rules == nil {
		return fmt.Errorf("%s could not read policy rule order", family)
	}
	capture, _ := strconv.Atoi(linuxRulePriority)
	kernelReturn, _ := strconv.Atoi(linuxnet.KernelReturnPriority)
	seenKernelReturn := false
	for _, rule := range rules {
		priority, err := strconv.Atoi(string(rule["priority"]))
		if err != nil {
			return fmt.Errorf("%s policy rule has no numeric priority", family)
		}
		if priority >= capture || (priority == 0 && isLocalLookup(rule)) {
			continue
		}
		if priority == kernelReturn && !seenKernelReturn && isKernelReturnLookup(rule) {
			seenKernelReturn = true
			continue
		}
		return fmt.Errorf("%s policy rule priority %d precedes AckTier exit capture at %d", family, priority, capture)
	}
	return nil
}

func isKernelReturnLookup(rule map[string]json.RawMessage) bool {
	// Priority was checked by the caller. The four remaining fields must match
	// the installed rule exactly, without extra selectors or actions.
	if len(rule) != 5 || string(rule["src"]) != `"all"` ||
		strings.Trim(string(rule["table"]), `"`) != linuxnet.KernelReturnTable {
		return false
	}
	for _, key := range []string{"fwmark", "fwmask"} {
		mark, err := strconv.ParseUint(strings.Trim(string(rule[key]), `"`), 0, 32)
		if err != nil || mark != linuxnet.KernelReturnMark {
			return false
		}
	}
	return true
}

func isLocalLookup(rule map[string]json.RawMessage) bool {
	table := string(rule["table"])
	if table != `"local"` && table != `"255"` && table != `255` {
		return false
	}
	// Only the ordinary local-address lookup is enough to justify an early
	// rule. Never treat goto, inversion or other actions as a local exception.
	for key := range rule {
		switch key {
		case "priority", "src", "dst", "table", "protocol":
		default:
			return false
		}
	}
	return true
}
