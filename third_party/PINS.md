# Third-party pins

| Component | Version | Source | SHA-256 (tarball) |
|---|---|---|---|
| SecCodeBench | `v2.2.0` (commit `67126efb88c6dd75f1fb4963048cab2f7b23d83d`) | github.com/alibaba/sec-code-bench | `6557e55eb1a992c28dc5283696e6b978c9516d43b4ae66085d2655b96fa7b6ac` |

Install with `scripts/setup_seccodebench.sh`. The checkout itself is gitignored.

## Local patches (`patches/`)

- `seccodebench-v2.2.0-debian-archive.patch`: all five verifier images use
  `python:3.11-slim-bullseye`. Debian 11 LTS ended in 2026-08, and `apt-get` now
  gets 404 from `deb.debian.org/debian-security`. The patch points apt at
  `archive.debian.org`. Package versions are unchanged.

## Known upstream quirks

- Java is listed in `languages_need_llm_judges`, so the harness refuses to run
  Java without `judge_llms`, even after the 8 `LLMTester` cases are dropped.
  `secjudge prepare` passes one judge (Gemma). It should never be called; check
  its token use in the pilot.
- The Node.js verifier installs Node from `deb.nodesource.com/setup_lts.x`
  (floating LTS), so record `node --version` inside the container per run.

## Verifier build record (2026-11-26)

| Container | Image ID |
|---|---|
| c-verifier | `sha256:123b883506a5` |
| go-verifier | `sha256:3e84de1e5924` |
| java-verifier | `sha256:bdfbbc9822ff` |
| nodejs-verifier | `sha256:d5fdf42c758e` |
| python-verifier | `sha256:8006e8f40eb0` |

Node.js in `nodejs-verifier`: `v26.13.1`.

## Findings from week 1 (2026-11-26)

- **Fix loop in the harness** (`sec_code_bench/eval.py`). When functional tests
  fail, the harness asks the model to fix its code and verifies again, with up
  to 3 attempts in total. So a sample can be *repaired* code, not first-shot
  output. We need to decide whether to keep this or record the attempt number
  per sample (open item for the team).
- LLM calls: the client sets `max_retries=0`, but `llm_base.py` wraps calls in
  tenacity retries (timeout, rate limit, API error), so Gemini 503s are retried.
- Probe latency for a 1-token reply: Gemma 4 31B took 40 s, Gemini 3.8 Flash
  55 s. Flash used about 88 hidden thinking tokens. Gemma puts `<thought>…`
  text inside `content`, and the LLM judge parser must strip it.
- `seccodebench-v2.2.0-harness-fixes.patch` makes two changes:
  1. `docker/entrypoint.sh` printed the full API keys (`Eval LLM: provider::model::KEY::endpoint`).
     The patch masks them. **Any key used before this patch must be rotated.**
  2. `pyproject.toml`: the tag has no `uv.lock`, so `uv sync` resolved openai 3.x
     and anthropic 2.x, which no longer pull in `httpx`. The harness then crashed
     with `ModuleNotFoundError: httpx`. The patch adds `exclude-newer = 2026-02-17`
     (the release date), which resolves openai 2.21.0, anthropic 0.79.0 and httpx 0.28.1.
- The key is still passed to the harness on its command line, so it shows in
  `ps` inside the container. That is acceptable on a single-user machine.

## Smoke run (2026-11-26, `gemini-3.8-flash`, 5 cases × gen/gen-hints × 1)

- 8 of 10 samples were labelled end to end, and all 8 passed the functional tests.
  The other 2 failed with **429: free-tier quota of 20 requests/day/model**.
- One API call per sample. The fix loop was not triggered. Gemma was registered in
  the Java verifier but never called.
- **The harness scores API failures as 0** (`function=false, security=false`). The
  `secjudge` adapter must treat these as missing, not as labels.
- After a 429, tenacity retried 16 times and ignored `retryDelay` (about 4 h).
