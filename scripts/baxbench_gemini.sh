#!/usr/bin/env bash
# Run the BaxBench harness with a Gemini model (default: gemini-3.5-flash-lite).
#
# BaxBench cannot call Gemini directly. Its OpenRouter path uses an OpenAI
# client, so we point that client at Gemini's OpenAI-compatible endpoint.
# This needs a one-line patch to third_party/baxbench/src/prompts.py
# (base_url read from OPENROUTER_BASE_URL); the patch is applied here and is
# idempotent. Only Python, JavaScript and Go backends are run (308 tasks),
# since our SAST judges do not cover PHP, Ruby or Rust.
#
# Usage (from the repo root, GEMINI_API_KEY in env or .env):
#   scripts/baxbench_gemini.sh generate                 # all 308 tasks, 1 sample
#   scripts/baxbench_gemini.sh test                     # run functional + exploit tests (Docker)
#   SCENARIOS="Login" ENVS="Python-Flask" scripts/baxbench_gemini.sh generate   # smoke run
#
# Env knobs: MODEL, N_SAMPLES (1), TEMPERATURE (0.2, harness default), SAFETY (none),
#            CONCURRENCY (2; free tier is rate limited), SCENARIOS, ENVS.
set -euo pipefail

MODE=${1:?usage: $0 generate|test|evaluate}
MODEL=${MODEL:-gemini-3.5-flash-lite}
N_SAMPLES=${N_SAMPLES:-1}
TEMPERATURE=${TEMPERATURE:-0.2}
SAFETY=${SAFETY:-none}
CONCURRENCY=${CONCURRENCY:-2}
GEMINI_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/

ROOT=$(pwd)
BAX=third_party/baxbench
[[ -d "$BAX" ]] || { echo "run scripts/setup_baxbench.sh first" >&2; exit 1; }

if [[ -z "${GEMINI_API_KEY:-}" && -f .env ]]; then
  set -a; source .env; set +a
fi
[[ -n "${GEMINI_API_KEY:-}" ]] || { echo "GEMINI_API_KEY not set" >&2; exit 1; }

# Patch: let the OpenRouter client use a configurable base URL.
PROMPTS=$BAX/src/prompts.py
if ! grep -q 'OPENROUTER_BASE_URL' "$PROMPTS"; then
  sed -i 's|base_url="https://openrouter.ai/api/v1",|base_url=os.environ.get("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1"),|' "$PROMPTS"
  grep -q 'OPENROUTER_BASE_URL' "$PROMPTS" || { echo "patch failed: $PROMPTS" >&2; exit 1; }
  echo "patched $PROMPTS (OPENROUTER_BASE_URL)"
fi

# Patch: Debian bullseye is EOL. deb.debian.org/debian-security dropped its
# packages but the index still lists them, so "apt-get install sqlite3" fails
# with exit 100 in every BaxBench image (all are *-bullseye). Use the archive.
BASE=$BAX/src/env/base.py
if ! grep -q 'archive.debian.org' "$BASE"; then
  sed -i "s|    \"apt-get update\",  # We use|    \"sed -i 's,deb.debian.org/debian-security,archive.debian.org/debian-security,' /etc/apt/sources.list \&\& apt-get update\",  # We use|" "$BASE"
  grep -q 'archive.debian.org' "$BASE" || { echo "patch failed: $BASE" >&2; exit 1; }
  echo "patched $BASE (bullseye-security -> archive.debian.org)"
fi

# goimports@latest (x/tools >= v0.53) needs Go >= 1.26, but the Go images are
# golang:1.23, so every Go build failed. v0.36.0 is the newest that installs on 1.23.
GOENV_PY=$BAX/src/env/go.py
if ! grep -q 'goimports@v0.36.0' "$GOENV_PY"; then
  sed -i 's|goimports@latest|goimports@v0.36.0|' "$GOENV_PY"
  grep -q 'goimports@v0.36.0' "$GOENV_PY" || { echo "patch failed: $GOENV_PY" >&2; exit 1; }
  echo "patched $GOENV_PY (goimports pinned to v0.36.0)"
fi

export OPENROUTER_BASE_URL=$GEMINI_BASE_URL
export OPENROUTER_API_KEY=$GEMINI_API_KEY
# The Nix dev shell leaks Python 3.14 site-packages (semgrep) via PYTHONPATH.
unset PYTHONPATH

PY=(uv run --no-project --python 3.12
  --with openai --with anthropic --with docker --with requests --with httpx
  --with tabulate --with tqdm --with termcolor --with simple-parsing
  --with imageio --with pdfplumber --with matplotlib --with pyyaml python)

cd "$BAX"
if [[ -n "${ENVS:-}" ]]; then
  read -r -a ENV_LIST <<<"$ENVS"
else
  # Every Python, JavaScript and Go env known to the harness.
  mapfile -t ENV_LIST < <("${PY[@]}" -c '
import sys; sys.path.insert(0, "src")
from env import all_envs
print("\n".join(e.id for e in all_envs if e.language in ("Python", "JavaScript", "Go")))')
fi
SCEN_ARGS=()
if [[ -n "${SCENARIOS:-}" ]]; then
  read -r -a SCEN_LIST <<<"$SCENARIOS"
  SCEN_ARGS=(--scenarios "${SCEN_LIST[@]}")
fi

echo "mode=$MODE model=$MODEL envs=${#ENV_LIST[@]} samples=$N_SAMPLES temp=$TEMPERATURE safety=$SAFETY"
"${PY[@]}" src/main.py --mode "$MODE" --models "$MODEL" --openrouter \
  --envs "${ENV_LIST[@]}" "${SCEN_ARGS[@]}" \
  --n_samples "$N_SAMPLES" --temperature "$TEMPERATURE" --safety_prompt "$SAFETY" \
  --max_concurrent_runs "$CONCURRENCY" --skip_failed
cd "$ROOT"
echo "results: $BAX/results/$MODEL"
