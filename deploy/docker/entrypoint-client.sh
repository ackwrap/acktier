#!/bin/sh
set -eu

if [ "$#" -gt 0 ]; then
  case "$1" in
    acktierd|/usr/local/bin/acktierd)
      shift
      ;;
  esac
fi

is_daemon=0
if [ "$#" -eq 0 ]; then
  is_daemon=1
else
  case "$1" in
    daemon|run)
      is_daemon=1
      ;;
    -h|--help|-help)
      is_daemon=0
      ;;
    -*)
      is_daemon=1
      ;;
  esac
fi

# In daemon mode, automatically wire /etc/acktier/client.json when mounted.
# If neither CLI flags nor a config file are supplied, persist node identity
# and enrollment state under the /var/lib/acktier volume.
if [ "$is_daemon" -eq 1 ]; then
  if [ -z "${ACKTIER_CONFIG:-}" ] && [ -f /etc/acktier/client.json ]; then
    export ACKTIER_CONFIG=/etc/acktier/client.json
  fi
  if [ "$#" -eq 0 ] && [ -z "${ACKTIER_CONFIG:-}" ]; then
    set -- -state /var/lib/acktier/acktierd-state.json
  fi
fi

exec /usr/local/bin/acktierd "$@"
