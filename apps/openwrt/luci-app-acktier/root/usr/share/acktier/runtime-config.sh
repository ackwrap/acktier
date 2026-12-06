# SPDX-License-Identifier: Apache-2.0
# Sourced by the LuCI rpcd backend; all persistent settings remain in UCI.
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
	local protocol addr host mode limit ttl routes upnp lan strict nofb nofb_kind item
	if [ "$2" = 1 ]; then
		json_init
		for protocol in udp hy2 anytls tcp; do
			addr="$(json_load "$1"; requested_option "${protocol}_addr")"
			[ "$addr" != off ] || addr=''
			json_add_string "$protocol" "$addr"
		done
		apply_local_json "/local/v1/transport-listeners?apply=1" "$(json_dump)" || return 1
	fi
	if [ "$3" = 1 ]; then
		json_load "$1" || return 1
		host="$(requested_option hostname)"
		mode="$(requested_option relay_mode)"
		limit="$(requested_option relay_max_mbps)"
		ttl="$(requested_option control_lease_ttl)"
		routes="$(requested_option advertised_routes)"
		upnp="$(requested_option upnp)"
		lan="$(requested_option lan_discovery)"
		strict="$(requested_option block_direct_bypass)"
		nofb=''
		json_get_type nofb_kind exit_no_fallback
		[ -z "$nofb_kind" ] || json_get_var nofb exit_no_fallback
		json_init
		[ -z "$host" ] || json_add_string hostname "$host"
		json_add_string relayMode "${mode:-auto}"
		json_add_double maxRelayMbps "${limit:-0}"
		json_add_string controlLeaseTTL "${ttl:-4h}"
		[ -z "$upnp" ] || json_add_boolean enableUpnp "$upnp"
		[ -z "$lan" ] || json_add_boolean enableLanDiscovery "$lan"
		[ -z "$strict" ] || json_add_boolean blockDirectBypass "$strict"
		[ -z "$nofb" ] || json_add_boolean exitNoFallback "$nofb"
		json_add_array advertisedRoutes
		set -f
		for item in $(printf '%s' "$routes" | tr ',;' '  '); do json_add_string '' "$item"; done
		json_close_array
		apply_local_json /local/v1/runtime-config "$(json_dump)" || return 1
	fi
)
