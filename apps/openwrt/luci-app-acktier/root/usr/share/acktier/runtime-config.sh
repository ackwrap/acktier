# SPDX-License-Identifier: Apache-2.0
# Sourced by the LuCI rpcd backend for UCI and live runtime configuration updates.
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

configured_option() {
	local stored
	if stored="$(uci_get "$1")"; then printf '%s' "$stored"; return; fi
	case "$1" in
		udp_addr|hy2_addr|anytls_addr|tcp_addr) printf '0.0.0.0:0' ;;
		upnp|lan_discovery|allow_lan_access|firewall_masquerade) printf 1 ;;
		enabled|block_l2_outbound|block_direct_bypass|exit_no_fallback|insecure_http|relay_max_mbps) printf 0 ;;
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

valid_transport_listener() {
	local value="$1" port
	[ -z "$value" ] && return 0
	case "$value" in *:*) ;; *) return 1 ;; esac
	case "$value" in *[!a-zA-Z0-9_.:%\[\]-]*) return 1 ;; esac
	port="${value##*:}"
	case "$port" in ''|*[!0-9]*) return 1 ;; esac
	[ "${#port}" -le 5 ] && [ "$port" -le 65535 ]
}

# Stage a single request separately so a failed option write cannot leave
# changes behind for a later LuCI action to commit.
handle_set_transport_listeners() {
	local protocol value payload="$1" applied_live=0
	json_load "$1" || { rpc_error "invalid listener settings"; return; }
	set --
	for protocol in udp hy2 anytls tcp; do
		if ! json_is_a "$protocol" string; then
			rpc_error "$protocol: expected a listen address"
			return
		fi
		json_get_var value "$protocol"
		if ! valid_transport_listener "$value"; then
			rpc_error "$protocol: invalid listen address or port"
			return
		fi
		set -- "$@" "${UCI_PKG}.main.${protocol}_addr=${value:-off}"
	done
	if is_daemon_running; then
		apply_local_json "/local/v1/transport-listeners?apply=1" "$payload" || return 0
		applied_live=1
	fi
	json_init
	if commit_config_options "$@"; then
		json_add_boolean "ok" 1
		json_add_boolean "appliedLive" "$applied_live"
		json_add_boolean "restarted" 0
	else
		[ "$applied_live" = 0 ] || apply_hot_options '{}' 1 0 >/dev/null
		json_add_boolean "ok" 0
		json_add_string "error" "could not save transport listeners"
	fi
	json_dump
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
	local protocol addr host mode limit ttl routes upnp lan strict='' nofb='' l2='' item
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
		if json_is_a block_l2_outbound boolean; then json_get_var l2 block_l2_outbound; fi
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
	elif [ -n "$strict$nofb$l2" ]; then
		json_init
	else
		return 0
	fi
	[ -z "$strict" ] || json_add_boolean blockDirectBypass "$strict"
	[ -z "$nofb" ] || json_add_boolean exitNoFallback "$nofb"
	[ -z "$l2" ] || json_add_boolean blockL2Outbound "$l2"
	apply_local_json /local/v1/runtime-config "$(json_dump)"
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

handle_set_config() {
	local requested="$1" k value prev restart=0 restart_failed=0 hot_runtime=0 hot_listeners=0 confirmed
	json_load "$1" || { rpc_error "invalid settings"; return; }
	set --

	for k in udp_addr hy2_addr anytls_addr tcp_addr; do
		if json_is_a "$k" string; then
			json_get_var value "$k"
			if [ "$value" != off ] && ! valid_transport_listener "$value"; then
				rpc_error "$k: invalid listen address or port"
				return
			fi
			prev="$(configured_option "$k")"
			[ "$value" != "$prev" ] && hot_listeners=1
			set -- "$@" "${UCI_PKG}.main.${k}=${value}"
		fi
	done
	for k in enabled upnp lan_discovery allow_lan_access block_l2_outbound block_direct_bypass exit_no_fallback insecure_http firewall_masquerade; do
		if json_is_a "$k" boolean; then
			json_get_var value "$k"
			prev="$(configured_option "$k")"
			# Older UCI values may differ from the daemon's persisted exit policy.
			case "$k" in block_l2_outbound|block_direct_bypass|exit_no_fallback) hot_runtime=1 ;; esac
			set -- "$@" "${UCI_PKG}.main.${k}=${value}"
			if [ "$k" = enabled ] && [ "$value" = 0 ]; then
				set -- "$@" "${UCI_PKG}.main.trusted_join_pending=0"
			fi
			if [ "$value" != "$prev" ]; then
				case "$k" in
					upnp|lan_discovery|block_l2_outbound|block_direct_bypass|exit_no_fallback) hot_runtime=1 ;;
					*) restart=1 ;;
				esac
			fi
		fi
	done

	for k in server_url auth_key hostname owner_trust tls_ca tun_mode ifname exit_forwarding relay_mode relay_max_mbps exit_node advertised_routes control_lease_ttl; do
		if json_is_a "$k" string || json_is_a "$k" int || json_is_a "$k" double; then
			json_get_var value "$k"
			prev="$(configured_option "$k")"
			set -- "$@" "${UCI_PKG}.main.${k}=${value}"
			if [ "$value" != "$prev" ]; then
				case "$k" in
					hostname|advertised_routes|relay_mode|relay_max_mbps|control_lease_ttl) hot_runtime=1 ;;
					*) restart=1 ;;
				esac
			fi
		fi
	done

	if json_is_a mtu int; then
		json_get_var value mtu
		prev="$(configured_option mtu)"
		set -- "$@" "${UCI_PKG}.main.mtu=${value}"
		[ "$value" != "$prev" ] && restart=1
	fi

	if [ "$restart" -eq 1 ]; then
		json_get_var confirmed confirmExitRestart
		if exit_restart_requires_confirm "$confirmed"; then
			printf '{"confirmExitRestart":true}'
			return
		fi
	fi
	save_runtime_options "$requested" "$hot_listeners" "$hot_runtime" "$restart" "$@" || return 0
	if [ "$restart" -eq 1 ]; then
		if ! /etc/init.d/acktier restart >/dev/null 2>&1; then
			restart_failed=1
		fi
	fi

	json_init
	json_add_boolean "ok" 1
	json_add_boolean "restarted" "$restart"
	json_add_boolean "restartFailed" "$restart_failed"
	json_add_boolean "daemonRunning" "$(is_daemon_running && echo 1 || echo 0)"
	json_dump
}
