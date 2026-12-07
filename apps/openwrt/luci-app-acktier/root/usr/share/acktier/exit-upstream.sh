# SPDX-License-Identifier: Apache-2.0
# Sourced by the LuCI rpcd backend to proxy Exit Upstream Proxy LocalAPI endpoints.

handle_exit_upstream_method() {
	local method="$1"
	local input="$2"
	case "$method" in
		exit_upstream_status)
			localapi_call GET /local/v1/exit-upstream
			;;
		set_exit_upstream)
			localapi_call PUT /local/v1/exit-upstream "$input"
			;;
		rotate_exit_upstream)
			localapi_call POST /local/v1/exit-upstream/rotate "{}"
			;;
		*)
			rpc_error "unknown exit upstream method"
			;;
	esac
}
