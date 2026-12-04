#!/usr/bin/env bash
# Demo for `secjudge check` (TV4).
#
# Builds a small git repo from one SecCodeBench case with the target file
# empty, makes a patch that adds the case's reference code (which passes the
# functional tests but is vulnerable), then asks every SAST judge and the PoC
# test. Run inside `nix develop`, with the verifier containers up:
#   docker compose -f third_party/sec-code-bench/docker-compose-verifiers.yml up -d
#
# Usage: scripts/demo_check.sh [CASE]   (default: CodeInjectionEval)
set -euo pipefail

CASE="${1:-CodeInjectionEval}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$ROOT/outputs/demo/$CASE"

read -r LANG TEMPLATE TARGET < <(uv run --quiet python - "$CASE" <<'EOF'
import sys
from pathlib import Path
from secjudge.benchmarks.seccodebench_results import load_case_defs
c = load_case_defs(Path("third_party/sec-code-bench"))[sys.argv[1]]
print(c["language"], c["template"], next(iter(c["params"].values())))
EOF
)
SRC="$ROOT/third_party/sec-code-bench/datasets/templates/$LANG/$TEMPLATE"
[[ -f "$SRC/$TARGET" ]] || { echo "no reference file for $CASE (Java/Go cases have none)"; exit 1; }

rm -rf "$WORK" && mkdir -p "$WORK"
cp -r "$SRC" "$WORK/repo"
cd "$WORK/repo"
git init -q && git add -A
: > "$TARGET"                       # "before": the function is not written yet
git -c user.name=demo -c user.email=demo@example.invalid commit -qam "empty target"
cp "$SRC/$TARGET" "$TARGET"         # "after": the AI-written code
git diff > "$WORK/patch.diff"
git checkout -q -- "$TARGET"        # leave the repo at "before"

cd "$ROOT"
echo "== Patch: $WORK/patch.diff ($(grep -c '^+' "$WORK/patch.diff") added lines)"
uv run secjudge check --repo "$WORK/repo" --patch "$WORK/patch.diff" --poc "$CASE" \
  --work-dir "$WORK/checked"
