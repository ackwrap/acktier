# SPDX-License-Identifier: Apache-2.0
# Sourced by the LuCI rpcd backend to proxy Zero-Center P2P LocalAPI endpoints.

ensure_p2p_daemon_running() {
	is_daemon_running && return 0
	if ! commit_config_options "${UCI_PKG}.main.enabled=1" ||
		! /etc/init.d/acktier enable >/dev/null 2>&1 ||
		! /etc/init.d/acktier reload >/dev/null 2>&1; then
		rpc_error "could not start acktierd"
		return 1
	fi
	if ! wait_for_daemon; then
		rpc_error "acktierd did not become ready for decentralized mesh setup"
		return 1
	fi
	return 0
}

handle_p2p_method() {
	local method="$1"
	local input="$2"
	case "$method" in
		p2p_status)
			localapi_call GET /local/v1/p2p/status
			;;
		p2p_init)
			ensure_p2p_daemon_running || return 0
			localapi_call POST /local/v1/p2p/init "$input"
			;;
		p2p_invite)
			localapi_call POST /local/v1/p2p/invite "$input"
			;;
		p2p_join)
			ensure_p2p_daemon_running || return 0
			localapi_call POST /local/v1/p2p/join "$input"
			;;
		p2p_approve)
			localapi_call POST /local/v1/p2p/approve "$input"
			;;
		p2p_revoke)
			localapi_call POST /local/v1/p2p/revoke "$input"
			;;
		p2p_recovery_export)
			localapi_call POST /local/v1/p2p/recovery/export "$input"
			;;
		p2p_recovery_import)
			ensure_p2p_daemon_running || return 0
			localapi_call POST /local/v1/p2p/recovery/import "$input"
			;;
		*)
			rpc_error "unknown p2p method"
			;;
	esac
}
