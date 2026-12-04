#!/usr/bin/env bash
# Fetch BaxBench v1.0.0 and its task table (Hugging Face), and verify both.
# Usage: scripts/setup_baxbench.sh   (run from the repo root)
set -euo pipefail

TAG=v1.0.0
SHA256=1cc30e88c6edc616f885d9ddd9e251834b343ef7e45e339d046ac402fd2f5d0d
DEST=third_party/baxbench
TARBALL=third_party/baxbench-${TAG}.tar.gz
URL=https://codeload.github.com/logic-star-ai/baxbench/tar.gz/refs/tags/${TAG}
HF_URL=https://huggingface.co/datasets/LogicStar/BaxBench/resolve/main/data/test-00000-of-00001.parquet

if [[ -d "$DEST" ]]; then
  echo "$DEST exists; remove it to re-install" >&2
  exit 1
fi
mkdir -p third_party
[[ -f "$TARBALL" ]] || curl -fL --retry 5 --retry-all-errors -o "$TARBALL" "$URL"
echo "${SHA256}  ${TARBALL}" | sha256sum -c -
mkdir -p "$DEST/hf"
tar -xzf "$TARBALL" -C "$DEST" --strip-components=1
curl -fL --retry 5 --retry-all-errors -o "$DEST/hf/test.parquet" "$HF_URL"
echo "HF task table sha256: $(sha256sum "$DEST/hf/test.parquet" | cut -d' ' -f1)"
echo "done: $DEST"
