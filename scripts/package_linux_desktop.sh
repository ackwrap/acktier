#!/usr/bin/env bash
# Wrap an existing, unmodified Linux desktop release bundle in DEB and RPM.
set -euo pipefail
version=${1:?usage: package_linux_desktop.sh VERSION DIST_DIRECTORY}
dist=$(cd "${2:?missing dist directory}" && pwd)
if [[ ! "$version" =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]{0,127}$ ]]; then
  echo "Invalid desktop version: $version" >&2
  exit 1
fi
PACKAGE_VERSION=${version#v}
if [[ ! "$PACKAGE_VERSION" =~ ^[0-9] ]]; then
  PACKAGE_VERSION="0.0.0-$version"
fi
export PACKAGE_VERSION

config=$(cd "$(dirname "$0")/../deploy/linux-desktop" && pwd)
name="acktier-desktop-$version-linux-amd64"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
mkdir bundle
tar -xzf "$dist/$name.tar.gz" -C bundle --strip-components=1
test -x bundle/acktier_app
test -x bundle/acktierd
cp "$config"/*.desktop "$config/nfpm.yaml" "$config/postinstall" .
for format in deb rpm; do
  nfpm package --config nfpm.yaml --packager "$format" --target "$name.$format"
done
mv "$name.deb" "$name.rpm" "$dist/"
