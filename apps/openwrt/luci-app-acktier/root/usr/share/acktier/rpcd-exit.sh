# SPDX-License-Identifier: Apache-2.0
# Sourced by the LuCI rpcd backend for exit-node, direct-bypass, and overview RPCs.

# Automatic exit changes update the daemon state without going through UCI.
# Both JSON fields use omitempty, so a missing field in a saved state is false.
add_saved_exit_guards() {
	local file="$1"
	[ -f "$file" ] && [ -r "$file" ] || return 0
	# Unlike the guards, allowLanAccess is always serialized, including false.
	case "$(jsonfilter -i "$file" -e '@.allowLanAccess' 2>/dev/null)" in
		true|false) ;;
		*) return 0 ;;
	esac
	json_add_boolean block_direct_bypass "$([ "$(jsonfilter -i "$file" -e '@.blockDirectBypass' 2>/dev/null)" = true ] && echo 1 || echo 0)"
	json_add_boolean exit_no_fallback "$([ "$(jsonfilter -i "$file" -e '@.exitNoFallback' 2>/dev/null)" = true ] && echo 1 || echo 0)"
}

commit_exit_guards() {
	local strict="$1" nofb="$2"
	set --
	[ -z "$strict" ] || set -- "$@" "${UCI_PKG}.main.block_direct_bypass=$strict"
	[ -z "$nofb" ] || set -- "$@" "${UCI_PKG}.main.exit_no_fallback=$nofb"
	commit_config_options "$@"
}

# Snapshot only the guards explicitly being edited. In particular, neither
# applying nor rolling back an unrelated option should change either guard.
previous_exit_guards() (
	local strict='' nofb='' status
	json_load "$1" || return 1
	if json_is_a block_direct_bypass boolean; then strict=1; fi
	if json_is_a exit_no_fallback boolean; then nofb=1; fi
	if [ -z "$strict$nofb" ]; then printf '{}'; return; fi
	status="$(localapi_call GET /local/v1/status)"
	json_load "$status" || return 1
	if [ -n "$strict" ]; then json_is_a blockDirectBypass boolean && json_get_var strict blockDirectBypass || return 1; fi
	if [ -n "$nofb" ]; then json_is_a exitNoFallback boolean && json_get_var nofb exitNoFallback || return 1; fi
	json_init
	[ -z "$strict" ] || json_add_boolean block_direct_bypass "$strict"
	[ -z "$nofb" ] || json_add_boolean exit_no_fallback "$nofb"
	json_dump
)

exit_restart_requires_confirm() {
	local confirmed="$1" active
	[ "$confirmed" != 1 ] && is_daemon_running || return 1
	active="$(localapi_call GET /local/v1/status | jsonfilter -e '@.exitNode' 2>/dev/null)"
	[ -n "$active" ]
}

validate_exit_bypass_fields() {
	local field kind
	for field in exitBypass exitBypassDomains exitBypassDns; do
		json_get_type kind "$field"
		case "$kind" in
			''|array) ;;
			*)
				rpc_error "$field: expected an array"
				return 1
				;;
		esac
	done
	json_get_type kind exitBypassCn
	case "$kind" in
		''|boolean) ;;
		*)
			rpc_error "exitBypassCn: expected a boolean"
			return 1
			;;
	esac
	return 0
}

handle_set_exit_node() (
	local input="$1" method="${2:-POST}" target strict='' nofb='' oldstrict='' oldnofb='' result
	json_load "$input" || { rpc_error "invalid exit settings"; return; }
	validate_exit_bypass_fields || return
	json_get_var target exitNode
	if json_is_a blockDirectBypass boolean; then json_get_var strict blockDirectBypass; fi
	if json_is_a exitNoFallback boolean; then json_get_var nofb exitNoFallback; fi
	if [ "$method" = POST ]; then
		case "$target" in ''|none|off) nofb=0 ;; esac
	elif ! json_is_a exitNode string || [ -z "$strict" ] || [ -z "$nofb" ]; then
		rpc_error "expected current exit and both protection flags"; return
	fi
	if [ -n "$strict" ]; then
		oldstrict="$(configured_option block_direct_bypass)"
		if [ "$strict" = "$oldstrict" ]; then strict=''; oldstrict=''; fi
	fi
	if [ -n "$nofb" ]; then
		oldnofb="$(configured_option exit_no_fallback)"
		if [ "$nofb" = "$oldnofb" ]; then nofb=''; oldnofb=''; fi
	fi
	commit_exit_guards "$strict" "$nofb" || { rpc_error "could not save exit settings"; return; }
	result="$(localapi_call "$method" /local/v1/exit-node "$input")"
	if ! json_load "$result" || ! json_is_a exitNode string; then
		commit_exit_guards "$oldstrict" "$oldnofb" || { rpc_error "exit update failed and saved settings could not be restored"; return; }
		if ! json_is_a error string; then rpc_error "invalid exit update response"; return; fi
	fi
	printf '%s' "$result"
)

handle_overview() {
	local st mesh running
	running="$(is_daemon_running && echo 1 || echo 0)"
	if [ "$running" = "1" ]; then
		st="$(localapi_call GET /local/v1/status)"
		mesh="$(localapi_call GET /local/v1/mesh)"
		printf '{"daemonRunning":true,"status":%s,"mesh":%s}' "${st:-null}" "${mesh:-null}"
	else
		printf '{"daemonRunning":false,"status":null,"mesh":null}'
	fi
}
