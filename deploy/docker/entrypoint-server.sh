#!/bin/sh
set -eu

if [ "$#" -gt 0 ]; then
  case "$1" in
    acktier-server|/usr/local/bin/acktier-server)
      shift
      ;;
  esac
fi

is_server=0
if [ "$#" -eq 0 ]; then
  is_server=1
else
  case "$1" in
    -h|--help|-help)
      is_server=0
      ;;
    -*)
      is_server=1
      ;;
  esac
fi

if [ "$is_server" -eq 1 ]; then
  if [ -z "${ACKTIER_SERVER_CONFIG:-}" ] && [ -f /etc/acktier/server.json ]; then
    export ACKTIER_SERVER_CONFIG=/etc/acktier/server.json
  fi
fi

# When neither CLI flags nor a config file (/etc/acktier/server.json or
# ACKTIER_SERVER_CONFIG) are provided, start with container-friendly defaults
# suitable for running behind a reverse proxy on a Docker private network.
# Mounting /etc/acktier/server.json or passing explicit CLI flags replaces all
# of these default arguments.
if [ "$#" -eq 0 ] && [ -z "${ACKTIER_SERVER_CONFIG:-}" ]; then
  set -- \
    -listen 0.0.0.0:15662 \
    -admin-listen same \
    -trusted-proxies private \
    -data /data/center/server.sqlite \
    -credentials-file /data/center/server-credentials.json \
    -center-node=false
fi

exec /usr/local/bin/acktier-server "$@"
