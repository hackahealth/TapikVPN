#!/usr/bin/env bash
# Fetch hev-socks5-tunnel (MIT, https://github.com/heiher/hev-socks5-tunnel) at a pinned release.
set -euo pipefail
TAG=2.21.0
COMMIT=74a76b9eca60f34b72f333f8664d353a0c9adf20
DEST="$(cd "$(dirname "$0")/.." && pwd)/app/src/main/jni/hev-socks5-tunnel"
if [ -d "$DEST/.git" ] && [ "$(git -C "$DEST" rev-parse HEAD)" = "$COMMIT" ]; then
  echo "hev-socks5-tunnel $TAG already present"; exit 0
fi
rm -rf "$DEST"
git clone --quiet --depth 1 --branch "$TAG" --recurse-submodules --shallow-submodules \
  https://github.com/heiher/hev-socks5-tunnel "$DEST"
ACTUAL="$(git -C "$DEST" rev-parse HEAD)"
if [ "$ACTUAL" != "$COMMIT" ]; then
  echo "hev-socks5-tunnel $TAG commit mismatch: expected $COMMIT, got $ACTUAL" >&2
  rm -rf "$DEST"; exit 1
fi
echo "hev-socks5-tunnel $TAG fetched"
