#!/usr/bin/env bash
# Fetch CWEval at a pinned commit and verify it.
# Usage: scripts/setup_cweval.sh   (run from the repo root)
set -euo pipefail

COMMIT=e9a2a124c8c53679b6d8d27adfd2f6c40e7576d7
SHA256=3d9ac52c5cdc06ca4fec075c714d303c6122cb416b8052f22f9828506e149e7
DEST=third_party/cweval
TARBALL=third_party/cweval-${COMMIT:0:7}.tar.gz
URL=https://codeload.github.com/Co1lin/CWEval/tar.gz/${COMMIT}

if [[ -d "$DEST" ]]; then
  echo "$DEST exists; remove it to re-install" >&2
  exit 1
fi
mkdir -p third_party
[[ -f "$TARBALL" ]] || curl -fL --retry 5 --retry-all-errors -o "$TARBALL" "$URL"
echo "${SHA256}  ${TARBALL}" | sha256sum -c -
mkdir -p "$DEST"
tar -xzf "$TARBALL" -C "$DEST" --strip-components=1
echo "done: $DEST"
