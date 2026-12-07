# SPDX-License-Identifier: Apache-2.0
# Sourced by the LuCI rpcd backend. Exit guards also persist in daemon state.
commit_config_options() (
	[ "$#" -gt 0 ] || return 0
	local staging entry
	staging="$(mktemp -d /tmp/acktier-uci.XXXXXX)" || return 1
	trap 'rm -f -- "$staging/$UCI_PKG"; rmdir -- "$staging"' EXIT
	for entry in "$@"; do
		uci -q -t "$staging" set "$entry" || return 1
	done
	uci -q -t "$staging" commit "$UCI_PKG"
)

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

handle_set_exit_node() (
	local input="$1" method="${2:-POST}" target strict='' nofb='' oldstrict='' oldnofb='' result
	json_load "$input" || { rpc_error "invalid exit settings"; return; }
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

configured_option() {
	local stored
	if stored="$(uci_get "$1")"; then printf '%s' "$stored"; return; fi
	case "$1" in
		udp_addr|hy2_addr|anytls_addr|tcp_addr) printf '0.0.0.0:0' ;;
		upnp|lan_discovery|allow_lan_access|firewall_masquerade) printf 1 ;;
		enabled|block_direct_bypass|exit_no_fallback|insecure_http|relay_max_mbps) printf 0 ;;
		tun_mode|exit_forwarding|relay_mode) printf auto ;;
		ifname) printf acktier0 ;;
		mtu) printf 1280 ;;
		control_lease_ttl) printf 4h ;;
		owner_trust) printf '%s' "$DEFAULT_TRUST" ;;
	esac
}

requested_option() {
	local value kind
	json_get_type kind "$1"
	if [ -n "$kind" ]; then
		json_get_var value "$1"
		printf '%s' "$value"
	else
		configured_option "$1"
	fi
}

apply_local_json() (
	local result
	result="$(localapi_call PUT "$1" "$2")"
	json_load "$result" || { rpc_error "invalid LocalAPI response"; return 1; }
	if json_is_a error string; then
		printf '%s' "$result"
		return 1
	fi
)

apply_hot_options() (
	local protocol addr host mode limit ttl routes upnp lan strict='' nofb='' item
	if [ "$2" = 1 ]; then
		json_init
		for protocol in udp hy2 anytls tcp; do
			addr="$(json_load "$1"; requested_option "${protocol}_addr")"
			[ "$addr" != off ] || addr=''
			json_add_string "$protocol" "$addr"
		done
		apply_local_json "/local/v1/transport-listeners?apply=1" "$(json_dump)" || return 1
	fi
	if [ "$3" != 0 ]; then
		json_load "$1" || return 1
		if json_is_a block_direct_bypass boolean; then json_get_var strict block_direct_bypass; fi
		if json_is_a exit_no_fallback boolean; then json_get_var nofb exit_no_fallback; fi
	fi
	if [ "$3" = 1 ]; then
		host="$(requested_option hostname)"
		mode="$(requested_option relay_mode)"
		limit="$(requested_option relay_max_mbps)"
		ttl="$(requested_option control_lease_ttl)"
		routes="$(requested_option advertised_routes)"
		upnp="$(requested_option upnp)"
		lan="$(requested_option lan_discovery)"
		json_init
		[ -z "$host" ] || json_add_string hostname "$host"
		json_add_string relayMode "${mode:-auto}"
		json_add_double maxRelayMbps "${limit:-0}"
		json_add_string controlLeaseTTL "${ttl:-4h}"
		[ -z "$upnp" ] || json_add_boolean enableUpnp "$upnp"
		[ -z "$lan" ] || json_add_boolean enableLanDiscovery "$lan"
		json_add_array advertisedRoutes
		set -f
		for item in $(printf '%s' "$routes" | tr ',;' '  '); do json_add_string '' "$item"; done
		json_close_array
	elif [ -n "$strict$nofb" ]; then
		json_init
	else
		return 0
	fi
	[ -z "$strict" ] || json_add_boolean blockDirectBypass "$strict"
	[ -z "$nofb" ] || json_add_boolean exitNoFallback "$nofb"
	apply_local_json /local/v1/runtime-config "$(json_dump)"
)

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

save_runtime_options() (
	local requested="$1" listeners="$2" runtime="$3" restart="$4" previous='{}' live=0
	shift 4
	if is_daemon_running && { [ "$listeners" = 1 ] || [ "$runtime" = 1 ]; }; then
		previous="$(previous_exit_guards "$requested")" || { rpc_error "could not read active exit settings"; return 1; }
		# procd loads other startup options; exit guards belong to daemon state.
		if [ "$restart" = 1 ]; then listeners=0; runtime=guards; fi
		live=1
		if ! apply_hot_options "$requested" "$listeners" "$runtime"; then
			apply_hot_options "$previous" "$listeners" "$runtime" >/dev/null
			return 1
		fi
	fi
	if ! commit_config_options "$@"; then
		if [ "$live" = 1 ] && ! apply_hot_options "$previous" "$listeners" "$runtime" >/dev/null; then
			rpc_error "could not save settings or restore the previous runtime configuration"
		else
			rpc_error "could not save settings"
		fi
		return 1
	fi
)
