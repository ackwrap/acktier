#!/bin/sh
# Run on OpenWrt with: sh scripts/check-openwrt-trusted-join.sh /usr/libexec/rpcd/acktier
set -e

rpc="${1:-/usr/libexec/rpcd/acktier}"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
sed '/^case "\$1" in$/,$d' "$rpc" > "$work/functions.sh"
. "$work/functions.sh"

DEFAULT_STATE="$work/state.json"
DEFAULT_TRUST="$work/owner-trust.json"
DEFAULT_TRUSTED_DIR="$work/trusted"
mkfifo "$work/release-join"

uci_get() {
	case "$1" in
		trusted_join_pending) cat "$work/pending" 2>/dev/null || true ;;
	esac
}

get_trusted_dir() { printf '%s\n' "$DEFAULT_TRUSTED_DIR"; }
get_server_for_trusted() { printf '%s\n' https://example.test; }
is_daemon_running() { return 1; }
wait_for_daemon() { [ -f "$work/services" ]; }

commit_config_options() {
	for option in "$@"; do
		case "$option" in
			*.trusted_join_pending=*) printf '%s\n' "${option##*=}" > "$work/pending" ;;
			*.enabled=1) touch "$work/enabled" ;;
		esac
	done
}

run_trusted_cli() {
	case "$1" in
		pair)
			read -r code
			[ "$code" = 'fixture' ] || return 1
			printf '%s\n' '{"publicKey":"fixture"}' > "$DEFAULT_TRUSTED_DIR/trust.json"
			;;
		join-local)
			touch "$work/join-entered"
			read -r decision < "$work/release-join"
			[ ! -f "$work/services" ] || return 1
			[ "$decision" = success ] || { echo 'fixture enrollment failed'; return 1; }
			touch "$work/joined"
			;;
	esac
}

start_trusted_services() { touch "$work/services"; }
logger() { printf '%s\n' "$*" > "$work/log"; }

wait_for_file() {
	for attempt in 1 2 3 4 5; do
		[ -e "$1" ] && return 0
		sleep 1
	done
	printf 'Missing %s\n' "$1" >&2
	return 1
}

for decision in success failure; do
	for file in enabled joined join-entered services pending log; do
		rm -f -- "$work/$file"
	done
	reply="$(
		exec 9>"$work/config.lock"
		flock -n 9
		handle_trusted_pair '{"code":"fixture","serverUrl":"https://example.test"}'
	)"
	[ "$(printf '%s' "$reply" | jsonfilter -e '@.localJoinPending')" = true ]
	wait_for_file "$work/join-entered"
	[ ! -e "$work/services" ]
	if (exec 9>"$work/config.lock"; flock -n 9); then
		echo 'Configuration lock was released before enrollment finished' >&2
		exit 1
	fi
	printf '%s\n' "$decision" > "$work/release-join"
	wait_for_file "$work/services"
	if [ "$decision" = success ]; then
		[ -e "$work/joined" ] && [ -e "$work/enabled" ]
		wait_for_daemon
		for attempt in 1 2 3 4 5; do
			[ "$(uci_get trusted_join_pending)" = 0 ] && break
			sleep 1
		done
		[ "$(uci_get trusted_join_pending)" = 0 ]
	else
		[ ! -e "$work/enabled" ]
		[ "$(uci_get trusted_join_pending)" = 1 ]
		grep -q 'fixture enrollment failed' "$work/log"
	fi
	(exec 9>"$work/config.lock"; flock 9)
done
