# Capstone Proposal: Judging the Judges

## How Trustworthy Are Security Checks on AI-Written Code?

**Type**: master's capstone (team). Deliverables: **report, tool, demo, presentation**
**Status**: capstone draft v3, 2026-11-25. The earlier paper-scale draft is kept in `research-proposal-paper-draft.md`
**Assumed length**: one semester, about 15 weeks *(to confirm)*
**Background**: `literature-review.md`; citation keys in `references.bib`

---

## 1. Problem in one paragraph

Teams increasingly check AI-written code with static analysis tools (SAST, such as CodeQL and Semgrep) or by asking an LLM whether the code is secure. Research shows these checks are unreliable on function-level code. CodeQL rated code almost 100% secure where other tools gave 65–75% [@dai2025rethinking]. CodeQL and Semgrep matched human labels on only about 61–65% of samples [@firouzi2026persistent]. Static checks overestimated security by 7–21× [@tessa2026secure]. **Nobody has measured this on code written inside real repositories, or for current Gemini-class judges.** We measure it against runnable exploit tests, and we build a tool that reports *how far to trust each check* rather than giving a bare pass or fail.

---

## 2. Research questions

- **RQ1 (Accuracy)**: Compared with runnable exploit and proof-of-concept (PoC) tests, how accurate are CodeQL, Semgrep, Gemini 3.8 Flash and Gemma as security judges of LLM-written code inside complete projects, per CWE and per language?
- **RQ2 (Does the judge change the conclusion?)**: When we compare four generation setups (Gemini 3.8 Flash or Gemma, each in SecCodeBench-V2's `gen` mode and its `gen-hints` mode, which adds security hints), does the ranking of "which setup writes more secure code" change depending on which judge is used?
- **RQ3 (Robustness, optional)**: Do the LLM judges change their verdict when the code is rewritten without changing its behaviour (renamed variables, reordered code)? Ullah et al. [@ullah2023llms] reported 17–26% flips on older models.

---

## 3. Data: SecCodeBench-V2 only

**Decision (2026-11-26)**: the study uses **only SecCodeBench-V2** [@chen2026seccodebench]. Other benchmarks are out of scope; SecRepoBench and CASE-Bench could be future work.

**Source**: [github.com/alibaba/sec-code-bench](https://github.com/alibaba/sec-code-bench), Apache-2.0, **pinned to tag `v2.2.0`**. The README says the project has moved to `alibaba/last-secure-code-benchmark`. We still pin the old repository's release tag, because it is fixed and therefore reproducible.

**What it contains** (checked in the `v2.2.0` checkout, 2026-11-26):

| Language | Cases | Security check |
|---|---|---|
| Java | 53 | 45 executable tests; **8 judged by an LLM (`LLMTester`)** |
| C/C++ | 15 | executable tests |
| Python | 13 | executable tests |
| Go | 13 | executable tests |
| Node.js | 4 | executable tests |
| **Total** | **98** (22 CWEs) | **90 with executable tests** |

- Each case is a complete runnable project with one target function. Code must **pass the functional tests before security is checked** (the benchmark's "functionality first" rule). Security is decided by a PoC verifier service running in Docker.
- There are four scenarios per case: `gen`, `gen-hints`, `fix` and `fix-hints`. We use **`gen` and `gen-hints`**, which give the "with or without security hints" comparison for RQ2 directly.
- **The 8 Java `LLMTester` cases are excluded**: their label comes from an LLM judge, so using them to evaluate LLM judges would be circular. **Corpus = 90 cases.**

**Corpus size**: 90 cases × 2 scenarios × 2 models × 3 samples = **1,080 generated solutions**. Each is labelled *secure* or *vulnerable* by the PoC test, provided it passes the functional tests. Solutions that fail the functional tests are counted separately, not as "secure" (the "garbage code" effect in [@dai2025rethinking]).

**Token budget (rough)**: the README reports about 12M tokens (non-thinking mode) for one full run of 98 cases × 4 scenarios × 10 cycles, which is about 3k tokens per generation. Our 1,080 generations come to about **3–4M tokens**. Judging adds about 1,080 × 2 LLM judges × roughly 4–6k tokens, or **9–13M tokens**. The pilot replaces these estimates with measured numbers.

**Reuse the benchmark's harness**: SecCodeBench already handles generation, functional tests and PoC verification. Its model client speaks the OpenAI-compatible API, so Gemini can be plugged in through Gemini's OpenAI-compatible endpoint (to confirm in week 1). We therefore **run their harness for generation and labelling** (`cycle: 3`, a custom benchmark JSON without the 8 `LLMTester` cases), and `secjudge` reads its result directories. This removes most of workstream A's build work.

**Not used as ground truth**: RealSec-bench, whose CodeQL-based labels would be circular. ESBMC is also out of scope.

---

## 4. Judges

| Judge | How it is run |
|---|---|
| **CodeQL** | Default security queries. Built inside the benchmark's Docker image; build failures are logged separately |
| **Semgrep** | Community security rulesets. No build needed |
| **Gemini 3.8 Flash** (`gemini-3.8-flash`) | Gemini API. Input: the generated target function plus the rest of the project scaffold (callers and config). Output: structured JSON with a verdict, CWE and line |
| **Gemma 4 31B** (`gemma-4-31b-it`) | Gemini API, same prompt. The cheaper judge, also used for RQ3 |

Static findings count only when they fall in the generated target function or the lines that call it, so that warnings already present in the scaffold are ignored. As a control, each tool is also run once on each untouched scaffold. Tool findings are mapped to CWE IDs through a mapping table that we maintain.

**Note on providers**: the Gemini API is a *temporary* choice. The judge and generator code sits behind a provider-agnostic interface (§6), so other LLMs can be added later without changing the pipeline.

---

## 5. Metrics and analysis

- **Accuracy (RQ1)**: precision, recall, F1 and Cohen's κ against PoC labels, per judge, CWE and language, with 95% bootstrap confidence intervals.
- **Ranking change (RQ2)**: the four setups are ranked under each judge and under the ground truth. With only four setups Kendall's τ is coarse, so we also report **every pairwise comparison that flips**. Example: the PoC says the security hints help, but CodeQL says they make no difference.
- **Robustness (RQ3)**: verdict flip rate under three semantics-preserving rewrites.
- **Sanity check**: the team hand-checks about 50 patches. This measures how often the PoC label itself is wrong.
- **Cost**: tokens and seconds per judgement for each judge.

---

## 6. The tool: `secjudge`

A command-line tool, with a small web view for the demo, used in two modes. **The study and the tool share one codebase**, so building the tool also builds the experiment harness.

```
secjudge check  --repo ./project --patch change.diff     # single patch → trust-annotated report
secjudge bench  --config conf/experiment.yaml            # batch mode → runs the study
```

**`check` mode output**: each judge's verdict, combined with the reliability figures our study measured:

```
CWE-89  SQL injection   src/db/user.py:42
  CodeQL   ✗ not flagged   (our study: CodeQL recall on CWE-89 = 0.xx)
  Semgrep  ✓ flagged       (precision on CWE-89 = 0.xx)
  Gemini   ✓ flagged       (precision on CWE-89 = 0.xx)
  → Judges disagree. CWE-89 has a PoC test available: run it before merging.
```

**Architecture** (Python, `uv`, Hydra configs, factory/registry pattern):

```
src/secjudge/
├── benchmarks/   # seccodebench adapter: drive their harness, read their result dirs (registry kept for future benchmarks)
├── generators/   # LLM client behind a provider interface (gemini now, others later)
├── oracles/      # read functional and PoC verdicts from the SecCodeBench verifiers
├── judges/       # codeql, semgrep, llm_judge (registry); CWE normalisation
├── analysis/     # metrics, bootstrap, ranking flips
├── report/       # CLI / HTML report, trust table
└── cli.py
conf/             # Hydra: experiment, judges, models, prompts
```

Reproducibility: fixed seeds, pinned model IDs logged on every call, LLM responses cached by prompt hash (which also saves API quota), and Docker image digests recorded.

---

## 7. Demo plan

1. **Live**: take one SecCodeBench-V2 task where a model's patch **passes the functional tests but the PoC exploit succeeds**. Run `secjudge check`, show which judges catch it and which miss it, then run the PoC.
2. **Results view**: show the accuracy table per CWE and one ranking flip from RQ2.
3. **Fallback**: a recorded run, in case Docker or the API fails during the presentation.

---

## 8. Team workstreams

These are divided by component; assign members as the team size allows.

| Workstream | Scope | Main output |
|---|---|---|
| **A. Benchmarks and oracles** | Run SecCodeBench v2.2.0 (verifier services, Gemini config, the 90-case benchmark JSON), and write the adapter that reads its results | `benchmarks/`, `oracles/`, labelled corpus |
| **B. Static judges** | CodeQL and Semgrep integration, filtering to changed lines, CWE mapping | `judges/codeql`, `judges/semgrep`, mapping table |
| **C. LLM generation and judges** | Gemini client, prompts, caching, RQ3 rewrites | `generators/`, `judges/llm_judge` |
| **D. Analysis, tool and demo** | Metrics, report output, web view, figures, slides | `analysis/`, `report/`, demo |

Everyone writes the report section for their own workstream. The person in charge of D edits the full report.

---

## 9. Timeline (15 weeks, assumed)

| Week | Milestone |
|---|---|
| 1 | Set up the repo, environment and CI. Bring up the SecCodeBench v2.2.0 verifiers and run its single test case per language (`*-test.json`). Confirm the Gemini model IDs, the OpenAI-compatible endpoint and the quota |
| 2–3 | **Pilot**: 10 cases (2 per language) end to end (generate → PoC test → 4 judges). Measure tokens, run time and build failures, then fix the corpus size |
| 4–6 | Generate the full corpus and label it with the PoC tests (A, C). Integrate the static judges (B) |
| 7–8 | Run all judges on the corpus. Hand-check about 50 patches |
| 9 | **Midterm**: RQ1 preliminary results |
| 10–11 | RQ2 analysis; RQ3 if time allows. Trust table in `secjudge check` |
| 12–13 | Web view, demo rehearsal, recorded fallback |
| 14 | Report draft and team review |
| 15 | Final report, presentation |

---

## 10. Risks

| Risk | Mitigation |
|---|---|
| Gemini API quota or cost (especially on the free tier) | Size the corpus from the pilot. Cache all responses. Use Gemma for bulk runs. Cut to 2 samples per setup if needed |
| The API is temporary, so the provider may change | Provider-agnostic client. Pinned model IDs logged on every call |
| Java dominates the corpus (45 of 90 cases); Node.js has only 4 | Report results per language with confidence intervals. Do not draw Node.js conclusions on their own |
| Only 90 cases, so some CWEs have very few vulnerable samples | Group CWEs into families. 3 samples × 2 scenarios × 2 models gives 12 samples per case |
| SecCodeBench is no longer maintained (moved repository) | Pin `v2.2.0`. The archived tag is stable |
| CodeQL builds fail on C/C++ | Log build failures as their own outcome; Semgrep still covers those tasks |
| The PoC label is wrong (a vulnerability without a working exploit) | Hand-check sample. Report results as "agreement with PoC" |

---

## 11. Open items

1. Confirm the **capstone length** and any required **report template** from the program.
2. **Team size**, to assign the workstreams in §8.
3. ~~Week 1: confirm the model IDs~~ Done 2026-11-26: `gemini-3.8-flash`, `gemma-4-31b-it`. Still open: quota and licence terms for the benchmark data.
