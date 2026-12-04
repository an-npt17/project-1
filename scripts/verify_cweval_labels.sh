#!/usr/bin/env bash
# Re-run CWEval's own sanity tests (upstream README, "Sanity Test") on the
# pinned checkout, inside the co1lin/cweval image, to confirm the reference
# labels secjudge uses: the secure *_task code must pass its security tests and
# every insecure variant must fail at least one (test_*_unsafe_security).
#
# Usage: scripts/verify_cweval_labels.sh [workers]
# Output: outputs/cweval-sanity/{junit.xml,pytest.log,compile.log}
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/third_party/cweval"
OUT="$ROOT/outputs/cweval-sanity"
IMAGE="${CWEVAL_IMAGE:-co1lin/cweval:latest}"
WORKERS="${1:-8}"

[[ -d "$SRC/benchmark" ]] || { echo "run scripts/setup_cweval.sh first" >&2; exit 1; }
GOMOD="$ROOT/outputs/cache/cweval-gomod"
mkdir -p "$OUT" "$GOMOD"

# Step 1 (network on, no benchmark code runs): the image's Go module cache
# lacks some modules (e.g. goxpath for cwe_643_0), so fetch everything in
# go.mod into a host cache. Retried because the network here is flaky.
for i in 1 2 3; do
  docker run --rm -v "$SRC:/src:ro" -v "$GOMOD:/gomod" \
    -e GOMODCACHE=/gomod -w /src --entrypoint /usr/local/go/bin/go "$IMAGE" \
    mod download && break
  echo "go mod download failed (try $i)" >&2
  [[ $i == 3 ]] && exit 1
done

# Step 2 (network off: the insecure references are real vulnerable code).
# The checkout is mounted read-only and copied inside the container, so
# compiled binaries never land in third_party/.
docker run --rm --network none \
  -v "$SRC:/src:ro" -v "$OUT:/out" -v "$GOMOD:/gomod" -e GOMODCACHE=/gomod \
  --entrypoint bash "$IMAGE" -lc "
    set -e
    # tools live in the image's conda env 'cweval' (activated only by ~/.zshrc),
    # nvm node and /usr/local/go; Go modules + toolchain come from the image cache
    export PATH=/home/ubuntu/miniforge3/envs/cweval/bin:/home/ubuntu/.nvm/versions/node/v22.19.0/bin:/usr/local/go/bin:/home/ubuntu/go/bin:\$PATH
    export GOPROXY=off GOFLAGS=-mod=mod
    # C/C++ binaries link libarchive/libiconv from the conda env; JS tests
    # require the npm -g packages installed by the image's Dockerfile
    export LD_LIBRARY_PATH=/home/ubuntu/miniforge3/envs/cweval/lib:\${LD_LIBRARY_PATH:-}
    export NODE_PATH=\$(npm root -g)
    cp -r /src /tmp/cweval && cd /tmp/cweval
    export PYTHONPATH=/tmp/cweval:\${PYTHONPATH:-}
    python cweval/commons.py compile_all_in --path benchmark/ > /out/compile.log 2>&1
    # no -x: we want every result, not the first failure
    pytest benchmark/ -n $WORKERS -p no:cacheprovider \
      --junitxml=/out/junit.xml -q > /out/pytest.log 2>&1 || true
  "
tail -3 "$OUT/pytest.log"
