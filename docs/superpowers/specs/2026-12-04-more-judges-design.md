# More judges: general vs specialist SAST, plus a formal judge

Date: 2026-12-04. Status: approved in chat ("do it"), built the same day.

## Why

Add more kinds of judges next to CodeQL, Semgrep and the LLM judges, so the
study can answer a sharper question: **do general multi-language SAST tools
(CodeQL, Semgrep, Opengrep) beat one specialist tool per language (Bandit,
gosec, Flawfinder/Cppcheck)?** A formal judge (ESBMC) is added for C/C++
memory-safety bugs.

## Goals / non-goals

- Goals: new judges plug into the existing `Judge` interface and `secjudge
  sast`; results on every dataset that has labelled samples (CWEval refs,
  SecCodeBench refs, SecCodeBench smoke run).
- Non-goals: DAST, SCA and secrets scanning (they do not match the benchmark
  CWEs; see chat 2026-12-04). No new labelling. No BaxBench run (it needs LLM
  generation first).
- Anti-goal: a judge that silently scores "safe" on a language it cannot read.
  Specialist and formal judges declare `languages`, and the runner writes no
  row for other languages.

## Approaches considered

1. **General + specialist SAST + ESBMC on C/C++ (picked).** Cheap (most tools
   emit CWE IDs), gives a clean comparison.
2. Formal tools in many languages (JBMC, ESBMC-Python, CrossHair): rejected,
   because these tools do not model injection/crypto CWEs, which are most
   non-C cases.
3. Fuzzing with bug detectors (Jazzer, libFuzzer): deferred, because it
   needs a harness per function.

## What was built

| Judge | Kind | Languages | Notes |
|---|---|---|---|
| `opengrep` | general | all | opengrep-rules, `security` tag only |
| `opengrep-taint` | general | all | + `--taint-intrafile` |
| `bandit` | specialist | python | tool defaults (LOW/LOW) |
| `gosec` | specialist | go | tool defaults |
| `flawfinder` | specialist | cpp | `--minlevel=1` (default) |
| `cppcheck` | specialist | cpp | `--enable=warning`, error/warning with a CWE |
| `esbmc` | formal | cpp | unwind 10, overflow check, 120 s per call |

Code: `src/secjudge/judges/{opengrep,specialist,esbmc}.py`; config
`conf/judges/all.yaml`; install `scripts/setup_tools.sh`; pins
`third_party/PINS.md`; analysis `scripts/sast_compare.py`; tests
`tests/test_more_judges.py`.

## Calls made by the builder (check these)

- FindSecBugs dropped: needs a Maven build per Java case, and only 1 Java
  sample has a PoC label.
- Tool defaults everywhere (no tuning), so the comparison is out-of-the-box.
- ESBMC entry point: the file's `main` if present (CWEval), else each
  non-static function with `--function` (SecCodeBench C). The second mode has
  no caller context, so it over-reports.
- Scoring uses the existing CWE-family match. `ANY-general` and
  `ANY-specialist` in `sast_compare.py` are unions per sample.
