# Capstone Proposal: Judging the Judges

## How Trustworthy Are Security Checks on AI-Written Code?

**Type**: master's capstone (team of 4). Deliverables: **report, tool, demo, presentation**
**Status**: capstone draft **v4, 2026-12-02**. v4 widens the data from SecCodeBench-V2 alone to **three benchmarks** (SecCodeBench-V2, CWEval, BaxBench), as decided on 2026-11-30. v3 (SecCodeBench-V2 only) is in git history. The paper-scale draft is kept in `research-proposal-paper-draft.md`
**Assumed length**: one semester, about 15 weeks *(to confirm)*
**Background**: `literature-review.md`; citation keys in `references.bib`

---

## 1. Problem in one paragraph

Teams check AI-written code with static analysis tools (SAST, such as CodeQL and Semgrep) or by asking an LLM whether the code is secure. Research shows these checks are unreliable. CodeQL rated code almost 100% secure where other tools gave 65–75% [@dai2025rethinking]. CodeQL and Semgrep matched human labels on only about 61–65% of samples [@firouzi2026persistent]. Static checks overestimated security by 7–21× [@tessa2026secure]. But each of these studies uses **one benchmark**, so we do not know whether a judge's accuracy is a property of the judge or of the benchmark. We measure four judges against **runnable security tests on three benchmarks** that differ in how much code the model writes (one function, one function inside a project, a whole backend app). The tool reports *how far to trust each judge* rather than a bare pass or fail.

---

## 2. Why three benchmarks

| | CWEval | SecCodeBench-V2 | BaxBench |
|---|---|---|---|
| What the model writes | one function, standalone | one function inside a runnable project | a whole backend app (API server) |
| Ground truth | security unit tests | PoC verifier service | exploits against the running app |
| Reference code with labels | **yes, 119 secure + 119 insecure** | partial: 13 labelled (C/C++, Python, Node.js templates) | **no** |
| Needs LLM generation | no (references); optional | yes | yes |
| Generation harness speaks Gemini | — | yes (OpenAI-compatible endpoint) | **no**: OpenAI, Anthropic, Together, OpenRouter |
| Languages we use | C, C++, Go, JS, Python | C/C++, Go, Java, Node.js, Python | Go, JS, Python (308 of 392 tasks) |
| Role in the study | **calibration**: balanced, paired, free | **main corpus**: LLM-written code, project context | **scale-up**: app-level code |

The three benchmarks form a ladder of code size. This lets us ask a question no single-benchmark study can answer: **does a judge's measured accuracy carry over from one benchmark to another?**

---

## 3. Research questions

- **RQ1 (Accuracy)**: Compared with the runnable security tests, how accurate are CodeQL, Semgrep, Gemini 3.8 Flash and Gemma 4 31B as security judges, per benchmark, CWE family and language?
- **RQ2 (Transfer)**: Does a judge's accuracy on one benchmark predict its accuracy on another, for the same CWE family? Where it does not, is the cause the code size, who wrote the code (human reference or LLM), or the judge setup (for example, CodeQL with or without an entry stub that marks function parameters as untrusted)?
- **RQ3 (Does the judge change the conclusion?)**: On SecCodeBench-V2 (`gen` vs `gen-hints`, two models) and, if generated, on BaxBench, does the ranking of "which setup writes more secure code" change with the judge?
- **RQ4 (Robustness, optional)**: Do the LLM judges change their verdict when the code is rewritten without changing behaviour? CWEval's secure/insecure pairs make this cheap: no generation is needed.

**Main pair-level metric (new in v4)**: CWEval gives a *minimal pair* per task (same task, one secure and one insecure version). A judge gets the pair right only if it flags the insecure version **and** not the secure one. This removes the effect of the class balance and shows whether the judge reacts to the vulnerability or to the topic of the code.

---

## 4. Data

### 4.1 CWEval (calibration, no API) — **done**

- `Co1lin/CWEval` commit `e9a2a12`, Apache-2.0. 119 tasks (C 31, C++ 21, Go 19, JS 23, Python 25), 31 CWEs.
- Each task has a secure reference and an insecure reference. **238 labelled samples (119/119)**.
- Labels verified on 2026-11-30: upstream sanity tests 968/968 pass in the pinned Docker image with the network off. Every secure reference passes all its tests; every insecure reference fails at least one security test.
- Limitation: the code is written by people, not by an LLM. Optional extension: generate with CWEval's own harness if API budget allows.

### 4.2 SecCodeBench-V2 (main corpus)

- `alibaba/sec-code-bench` tag `v2.2.0`. 90 cases with executable PoC tests (8 Java `LLMTester` cases excluded, because their label comes from an LLM).
- Scenarios `gen` and `gen-hints`. Models `gemini-3.8-flash` and `gemma-4-31b-it`.
- **Size depends on the API quota** (free tier: 20 requests/day/model):

| Plan | Samples per setup | Total generated |
|---|---|---|
| Full (paid) | 3 | 90 × 2 × 2 × 3 = 1,080 |
| Reduced | 1 | 90 × 2 × 2 = 360 |

- Code that fails the functional tests is counted separately, not as "secure". API errors are treated as missing, not as labels.
- Template references (13 labelled) are used now, before generation, as a pilot.

### 4.3 BaxBench (scale-up, needs a provider decision)

- `logic-star-ai/baxbench` `v1.0.0`, MIT. 392 tasks = 28 scenarios × 14 frameworks; we use the **308 Go/JS/Python tasks**.
- No reference solutions. Generation must go through BaxBench's harness, which does **not** call Gemini directly. Option: Gemini through OpenRouter (1 model × 1 sample = 308 apps). Each app is exploited by BaxBench's own tests.
- If no provider is approved by week 6, BaxBench is dropped and stays as future work. RQ1–RQ2 still stand on two benchmarks.

---

## 5. Judges

| Judge | How it is run |
|---|---|
| **CodeQL** | `<lang>-security-extended` suite, pinned packs. No build for C/C++, Java, JS, Python; autobuild for Go |
| **CodeQL-entry** | CodeQL plus a Flask/Express *entry stub* appended to the file, so function parameters count as untrusted input. Python and JS only. Findings on stub lines are dropped |
| **Semgrep** | `p/default` + `p/security-audit`, cached rulesets. No build |
| **Gemini 3.8 Flash** | Gemini API. Input: generated code plus scaffold context. Output: JSON with verdict, CWE, line |
| **Gemma 4 31B** | Same prompt. Cheaper; used for bulk runs and RQ4 |

Only findings in the generated code count. A finding "matches" when its CWE is in the same family as the task's CWE (`conf/cwe/`). The Gemini API is a temporary choice; the LLM client is provider-agnostic.

---

## 6. Metrics

- **RQ1**: precision, recall, F1, Cohen's κ, with 95% bootstrap intervals. Two counts: any finding, and finding with the right CWE family. Per benchmark, family and language.
- **RQ2**: for each judge × CWE family seen in ≥2 benchmarks, compare recall across benchmarks (difference with bootstrap interval). Report CodeQL and CodeQL-entry side by side.
- **CWEval pair accuracy**: share of tasks where the judge flags only the insecure version. Also report "flags both" (reacts to the topic) and "flags neither" (blind).
- **RQ3**: rank the setups under each judge and under the ground truth; list every pairwise comparison that flips.
- **RQ4**: verdict flip rate under three behaviour-preserving rewrites.
- **Sanity check**: hand-check about 50 samples to estimate how often the test label itself is wrong.
- **Cost**: tokens and seconds per judgement.

---

## 7. Results so far (SAST only, no API)

| Data | Judge | n | Precision | Recall | Recall (right CWE) | Pair accuracy |
|---|---|---|---|---|---|---|
| CWEval refs | CodeQL | 238 | 0.72 | 0.33 | 0.24 | 0.21 |
| CWEval refs | Semgrep | 238 | 0.68 | 0.23 | 0.16 | 0.13 |
| CWEval refs (Py/JS) | CodeQL | 96 | 0.93 | 0.27 | 0.25 | 0.25 |
| CWEval refs (Py/JS) | CodeQL-entry | 96 | 0.75 | 0.56 | 0.44 | 0.38 |
| CWEval refs (Py/JS) | Semgrep | 96 | 0.75 | 0.31 | 0.23 | 0.21 |
| SecCodeBench refs | CodeQL | 13 | 1.00 | 0.10 | 0.00 | — |
| SecCodeBench refs | Semgrep | 13 | 0.90 | 0.90 | 0.70 | — |
| SecCodeBench refs | CodeQL-entry | 12 | 0.82 | 1.00 | 0.78 | — |

First signal for RQ2: Semgrep's recall is 0.90 on SecCodeBench references but 0.23 on CWEval. SecCodeBench's vulnerable code mostly calls a well-known dangerous function (`eval`, `pickle.loads`, `strcpy`), which pattern rules catch. CWEval's weaknesses are often a missing check (weak crypto parameters, missing validation, SSRF), which a pattern cannot see. Neither tool finds any of CWEval's 10 vulnerable SSRF samples, and neither finds XSS or XPath injection (5 vulnerable samples each) with the right CWE. The SecCodeBench sample is small (13), so this is a hypothesis to test, not a finding.

Judge setup matters as much as judge choice: on the same 96 Python/JS CWEval samples, the entry stub doubles CodeQL's recall (0.27 → 0.56) but raises "flags both versions" from 1 to 9 pairs.

---

## 8. The tool: `secjudge`

```
secjudge sast --cweval | --references | --results <dir> | --baxbench <dir>   # batch judging
secjudge label-refs                                                           # PoC labels for templates
secjudge check --repo ./project --patch change.diff [--poc <case>]            # one patch + trust table
```

`check` prints each judge's verdict next to its measured precision and recall, flags disagreement, and can run the real PoC. Architecture: Python, `uv`, Hydra configs, registries for benchmarks and judges (`src/secjudge/{benchmarks,judges,oracles,report}`). Reproducibility: pinned commits and image digests (`third_party/PINS.md`), LLM responses cached by prompt hash.

---

## 9. Demo

1. **Live**: one SecCodeBench task where the code passes the functional tests but the exploit succeeds (`scripts/demo_check.sh CodeInjectionEval`). Show which judges catch it, then run the PoC.
2. **Transfer view**: one CWE family where a judge looks good on one benchmark and bad on another.
3. **Fallback**: recorded run.

---

## 10. Team

| Member | Scope | Main output |
|---|---|---|
| **TV1** Research | Related work, method, RQ3 analysis, report assembly, slides | Report, slides, `references.bib` |
| **TV2** Data | SecCodeBench generation, BaxBench generation, label pipeline, metrics script | Labelled corpora, metrics |
| **TV3** LLM | Judge prompt, Gemini/Gemma judging on all three benchmarks, RQ4 | LLM verdicts, prompts, cost |
| **TV4** SAST | CodeQL/Semgrep/CodeQL-entry on all benchmarks, CWE mapping, RQ2 analysis, `secjudge check` demo | SAST verdicts, transfer tables, demo |

---

## 11. Timeline (15 weeks, assumed; week 1 = 2026-11-23)

| Week | Milestone |
|---|---|
| 1–2 | ✅ Setup, SecCodeBench verifiers, SAST pipeline, reference pilot |
| 2 | ✅ CWEval added and labels verified; SAST on 238 CWEval samples |
| 3 | CodeQL-entry on CWEval; **LLM judge on CWEval refs** (476 calls); decide API billing and BaxBench provider |
| 4–6 | Generate SecCodeBench corpus (360 or 1,080). BaxBench generation if approved |
| 7–8 | All judges on all corpora. Hand-check 50 samples |
| 9 | **Midterm**: RQ1 + first RQ2 results |
| 10–11 | RQ2/RQ3 analysis; RQ4 if time allows |
| 12–13 | Demo, recorded fallback |
| 14–15 | Report, presentation |

---

## 12. Risks

| Risk | Mitigation |
|---|---|
| API quota (20 requests/day/model on the free tier) | CWEval needs no generation. Reduced SecCodeBench plan (360). Cache everything. Use Gemma for bulk |
| BaxBench cannot use Gemini directly | OpenRouter, or drop BaxBench (two benchmarks still answer RQ1–RQ2) |
| CWEval code is human-written, not LLM-written | State it. RQ2 compares it against SecCodeBench's LLM-written code on the same CWE families |
| Few samples per CWE family | Group CWEs into families; bootstrap intervals; no conclusions on families with < 5 vulnerable samples |
| Test label wrong (vulnerable but no working exploit) | Hand-check sample; report "agreement with the test" |
| CodeQL sees no untrusted source in library code | CodeQL-entry; Java/Go/C stubs if time allows |

---

## 13. Open items

1. **API billing** or another provider: decides 360 vs 1,080 samples and whether BaxBench runs.
2. Capstone length and report template from the program.
3. Licence check for redistributing benchmark-derived results (CWEval Apache-2.0, BaxBench MIT, SecCodeBench Apache-2.0).
