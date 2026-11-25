#!/usr/bin/env bash
# Fetch SecCodeBench v2.2.0, verify it, and apply our patches.
# Usage: scripts/setup_seccodebench.sh   (run from the repo root)
set -euo pipefail

TAG=v2.2.0
SHA256=6557e55eb1a992c28dc5283696e6b978c9516d43b4ae66085d2655b96fa7b6ac
DEST=third_party/sec-code-bench
TARBALL=third_party/sec-code-bench-${TAG}.tar.gz
URL=https://codeload.github.com/alibaba/sec-code-bench/tar.gz/refs/tags/${TAG}

if [[ -d "$DEST" ]]; then
  echo "$DEST exists; remove it to re-install" >&2
  exit 1
fi
mkdir -p third_party
[[ -f "$TARBALL" ]] || curl -fL --retry 5 --retry-all-errors -o "$TARBALL" "$URL"
echo "${SHA256}  ${TARBALL}" | sha256sum -c -
mkdir -p "$DEST"
tar -xzf "$TARBALL" -C "$DEST" --strip-components=1
for p in patches/seccodebench-${TAG}-*.patch; do
  echo "applying $p"
  patch -d "$DEST" -p1 --forward < "$p"
done
echo "done: $DEST"
