#!/bin/sh
# Run with OpenWrt's jshn and uci. All config, runtime snapshots and writes
# live in the disposable directory below; no daemon or router service is used.
set -eu
. /usr/share/libubox/jshn.sh
runtime="${1:-/usr/share/acktier/runtime-config.sh}"
. "$runtime"
. "$(dirname "$runtime")/rpcd-exit.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
UCI_PKG=acktier
mkdir "$work/config"
printf "%s\n" "config acktier 'main'" >"$work/config/acktier"
uci() { command uci -c "$work/config" "$@"; }
uci_get() { uci -q get "$UCI_PKG.main.$1"; }
is_daemon_running() { return 0; }
rpc_error() { printf '{"error":"%s"}' "$1"; }
localapi_call() {
	case "$1:$2" in
		GET:/local/v1/status) cat "$work/status" ;;
		POST:/local/v1/exit-node|PATCH:/local/v1/exit-node) cat "$work/result" ;;
		PUT:/local/v1/runtime-config)
			printf '%s\n' "$3" >>"$work/writes"
			printf '{"ok":true}'
			;;
		*) return 1 ;;
	esac
}
# jshn intentionally reads unset variables when optional keys are absent.
set +u
printf '{"blockDirectBypass":false,"exitNoFallback":false}' >"$work/status"
printf '{"exitNode":"router"}' >"$work/result"
reply="$(handle_set_exit_node '{"exitNode":"router","blockDirectBypass":true}')"
json_load "$reply"
json_is_a exitNode string
[ "$(uci_get block_direct_bypass)" = 1 ]
printf '{"error":"rejected"}' >"$work/result"
reply="$(handle_set_exit_node '{"exitNode":"router","blockDirectBypass":false}')"
json_load "$reply"
json_is_a error string
[ "$(uci_get block_direct_bypass)" = 1 ]

# Simulate pre-upgrade drift: UCI is true, the daemon is false. Editing the
# hostname must send neither guard, including when the UCI write fails.
: >"$work/writes"
save_runtime_options '{"hostname":"changed"}' 0 1 0 'acktier.main.hostname=changed'
json_load "$(cat "$work/writes")"
json_is_a hostname string
if json_is_a blockDirectBypass boolean || json_is_a exitNoFallback boolean; then exit 1; fi

# A successful live edit followed by an invalid UCI transaction must restore
# the previous *live* false, not UCI's stale true.
: >"$work/writes"
if save_runtime_options '{"block_direct_bypass":true}' 0 1 0 invalid >/dev/null; then exit 1; fi
[ "$(wc -l <"$work/writes")" -eq 2 ]
json_load "$(head -n 1 "$work/writes")"
json_get_var value blockDirectBypass
[ "$value" = 1 ]
json_load "$(tail -n 1 "$work/writes")"
json_get_var value blockDirectBypass
[ "$value" = 0 ]
if json_is_a exitNoFallback boolean; then exit 1; fi

printf '{"exitNode":"router"}' >"$work/result"
handle_set_exit_node '{"exitNode":"router","blockDirectBypass":false}' >/dev/null
[ "$(uci_get block_direct_bypass)" = 0 ]

# Simultaneous 3-tier strict save writes both UCI guards atomically and rolls both back on failure.
printf '{"exitNode":"router"}' >"$work/result"
reply="$(handle_set_exit_node '{"exitNode":"router","blockDirectBypass":true,"exitNoFallback":true}' PATCH)"
json_load "$reply"
json_is_a exitNode string
[ "$(uci_get block_direct_bypass)" = 1 ]
[ "$(uci_get exit_no_fallback)" = 1 ]

# A NetMap can clear the exit while UCI still says strict. Offline backups
# must reflect that persisted change (false fields are omitted by the daemon).
printf '{"allowLanAccess":true,"blockDirectBypass":true}' >"$work/state.json"
json_init
add_saved_exit_guards "$work/state.json"
json_get_var value exit_no_fallback
[ "$value" = 0 ]
json_get_var value block_direct_bypass
[ "$value" = 1 ]
json_init
add_saved_exit_guards "$work/missing.json"
if json_is_a exit_no_fallback boolean; then exit 1; fi
printf '{broken' >"$work/state.json"
add_saved_exit_guards "$work/state.json"
if json_is_a exit_no_fallback boolean; then exit 1; fi

printf '{"error":"strict-rejected"}' >"$work/result"
reply="$(handle_set_exit_node '{"exitNode":"router","blockDirectBypass":false,"exitNoFallback":false}' PATCH)"
json_load "$reply"
json_is_a error string
[ "$(uci_get block_direct_bypass)" = 1 ]
[ "$(uci_get exit_no_fallback)" = 1 ]

# Clearing exit node resets exit_no_fallback=0 in UCI while preserving block_direct_bypass=1.
printf '{"exitNode":""}' >"$work/result"
reply="$(handle_set_exit_node '{"exitNode":"","exitNoFallback":false}')"
json_load "$reply"
json_is_a exitNode string
[ "$(uci_get block_direct_bypass)" = 1 ]
[ "$(uci_get exit_no_fallback)" = 0 ]
echo 'OpenWrt exit guards: UCI persistence, unrelated edits and failure rollback passed.'

# Exercise the init script with no access to the system firewall.
(
	. "${2:-/etc/init.d/acktier}"
	FW4_FORWARD="$work/fw4/forward.nft"
	nft() {
		case "$*" in
			"-f -") cat >"$work/nat" ;;
			"list table inet fw4") return 0 ;;
			"delete table inet acktier_router") rm -f "$work/nat" ;;
			*) exit 1 ;;
		esac
	}
	fw4() {
		[ "$1" = reload ] || exit 1
		echo reload >>"$work/reloads"
	}
	ensure_firewall_forwarding test0 1 auto
	grep -q 'oifname "test0" masquerade' "$work/nat"
	grep -q 'oifname "test0" ct state != invalid jump accept_from_lan' "$FW4_FORWARD"
	grep -q 'chain reject_to_wan' "$FW4_FORWARD"
	grep -q 'chain drop_to_wan' "$FW4_FORWARD"
	if grep -q 'iifname "test0"' "$FW4_FORWARD"; then exit 1; fi
	ensure_firewall_forwarding test1 1 auto
	if grep -q 'test0' "$FW4_FORWARD"; then exit 1; fi
	ensure_firewall_forwarding test1 0 auto
	[ ! -f "$FW4_FORWARD" ] && [ ! -f "$work/nat" ] || exit 1
	[ "$(wc -l <"$work/reloads")" -eq 3 ]
	if ensure_firewall_forwarding 'test*' 1 auto; then exit 1; fi
	ensure_firewall_forwarding test0 1 memory
	[ ! -f "$FW4_FORWARD" ] && [ ! -f "$work/nat" ]
)
echo 'OpenWrt forwarding switch, interface changes and cleanup passed.'
