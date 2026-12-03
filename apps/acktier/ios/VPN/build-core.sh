#!/bin/sh
set -eu

export PATH="$PATH:/opt/homebrew/bin:/usr/local/bin:/usr/local/go/bin"
go_tool="${ACKTIER_GO:-go}"
if ! command -v "$go_tool" >/dev/null; then
  echo "error: AckTier needs Go 1.27.4 or newer. Put it on PATH or set ACKTIER_GO." >&2
  exit 1
fi

case "$PLATFORM_NAME" in
  iphoneos) variant="" ;;
  iphonesimulator) variant="-simulator" ;;
  *) echo "error: Unsupported AckTier iOS platform: $PLATFORM_NAME" >&2; exit 1 ;;
esac
clang="$(xcrun --sdk "$PLATFORM_NAME" --find clang)"
sdk="$(xcrun --sdk "$PLATFORM_NAME" --show-sdk-path)"

mkdir -p "$TARGET_TEMP_DIR" "$BUILT_PRODUCTS_DIR"
stage="$(mktemp -d "$TARGET_TEMP_DIR/ack-core.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
cd "$SRCROOT/../../.."

set --
for arch in $ARCHS; do
  case "$arch" in
    arm64) go_arch=arm64 ;;
    x86_64) go_arch=amd64 ;;
    *) echo "error: Unsupported AckTier iOS architecture: $arch" >&2; exit 1 ;;
  esac
  flags="-target ${arch}-apple-ios${IPHONEOS_DEPLOYMENT_TARGET}${variant} -isysroot \"$sdk\" -fapplication-extension"
  archive="$stage/$arch.a"
  GOOS=ios GOARCH="$go_arch" CGO_ENABLED=1 CC="\"$clang\"" \
    CGO_CFLAGS="$flags" CGO_LDFLAGS="$flags" \
    "$go_tool" build -trimpath -buildvcs=false -buildmode=c-archive \
      -o "$archive" ./cmd/acktier-mobile
  set -- "$@" "$archive"
done

xcrun lipo -create "$@" -output "$stage/libAckTierCore.a"
mv "$stage/libAckTierCore.a" "$BUILT_PRODUCTS_DIR/libAckTierCore.a"
