# Research Proposal (Draft): Judging the Judges

## Validity of SAST and LLM-Based Security Evaluation for LLM-Generated Code

**Status**: draft v2, 2026-11-25. Decided: **repository-level scope**; LLM judges are **Gemini 3.8 Flash and Gemma, accessed through the Gemini API** (see §3.2).
**Based on**: `literature-review.md` (§5 gap analysis); citation keys in `references.bib`

---

## 1. Motivation (5W1H)

| | |
|---|---|
| **What** | Measure how accurately rule-based SAST tools, LLM judges and hybrid setups detect security weaknesses in code written by LLMs, using executable ground truth as the reference |
| **Why** | Every claim of the form "model X is more secure" or "defense Y works" depends on the judge. Published evidence shows judges overestimating security by 7–21× [@tessa2026secure], CodeQL rating code about 100% secure where Bandit and Bearer give 65–75% [@dai2025rethinking], about 61–65% per-sample agreement with human labels [@firouzi2026persistent], and 97.8% of formally proven bugs missed [@blain2026broken] |
| **Who** | Benchmark builders, authors of secure-generation methods, and teams that use SAST or LLM review to gate AI-written code |
| **When** | Now. LLM judges are being built into benchmarks [@li2025safegenbench; @chen2026seccodebench] and CI pipelines before anyone has validated them |
| **Where** | Repository-level code generation and patching: model-written edits inside real projects, mainly C/C++, Java and Python. Function-level benchmarks serve only as a calibration baseline (§3.1) |
| **How** | Use benchmarks that ship executable PoC or security tests as ground truth. Run many judges on the same generated code. Measure agreement, rank stability and the failure modes of LLM judges |

---

## 2. Research questions and hypotheses

**RQ1 (Judge accuracy).** How do SAST tools and LLM judges compare with executable ground truth on LLM-generated code, broken down by CWE and language?
- *H1a*: SAST has high precision and low recall overall, as in [@esposito2024extensive], and its recall varies a lot by CWE.
- *H1b*: LLM judges have higher recall but lower precision than SAST, as in [@gnieciak2025large], and the advantage is largest for logic-level CWEs such as missing authorization and improper input validation.

**RQ2 (Conclusion stability).** When the judge changes, how much do rankings of models and secure-generation defenses change?
- *H2*: Kendall's τ between judge-induced rankings and the ground-truth ranking is below 0.6 for at least one widely used judge. At least one pairwise conclusion (model A vs B, plain vs agent scaffold, or with vs without security hints) reverses under some judge. Function-level studies have already shown such reversals [@dai2025rethinking; @tessa2026secure]; this study tests whether they also happen at repository level.

**RQ3 (LLM-judge failure modes).** Do LLM judges (a) favour code written by their own model family, and (b) change their verdict under semantics-preserving rewrites?
- *H3a*: A judge rates code from its own model family as more secure than its accuracy on that code justifies (self-preference).
- *H3b*: Renaming identifiers or adding irrelevant library calls flips at least 10% of verdicts, as in [@ullah2023llms].

**RQ4 (Hybrid judges).** On CWEs without a PoC, can a hybrid judge (SAST findings triaged by an LLM, or LLM-inferred taint specifications as in IRIS [@li2024iris]) get close to oracle-level accuracy at much lower cost?

---

## 3. Method

### 3.1 Ground-truth corpus (repository level)

Generated code is taken only from repository-level benchmarks that ship **executable security oracles**:

| Benchmark | Languages | Tasks | Oracle | Role |
|---|---|---|---|---|
| CASE-Bench [@yu2026ase] | Several (51 projects, real CVEs) | 145 | Functional tests plus a PoC exploit in Docker, validated in both directions | **Main set**. It also records which repository code enforces or undermines security, which helps when checking whether a judge's verdict reflects the actual context |
| SecRepoBench [@shen2025secrepobench] | C/C++ (27 repos, 15 CWEs) | 318 | Project tests plus OSS-Fuzz PoC under sanitizers | Main set for memory-safety CWEs |
| SecureVibeBench [@chen2025securevibebench] | C/C++ (41 OSS-Fuzz projects) | 105 | Functional tests plus static and dynamic oracles | Multi-file edits by agents |
| SecCodeBench-V2 [@chen2026seccodebench] | Java, C, Python, Go, JS | 98 | PoC tests (LLM judge for some scenarios) | Multilingual. **Only PoC-adjudicated scenarios are used**, because an LLM-judged label would make the comparison circular |
| CWEval [@peng2025cweval] | Function level | — | Outcome-driven tests | **Calibration only**: shows whether judge accuracy drops when moving from isolated functions to repository context |

**Excluded as ground truth**: RealSec-bench [@wang2026realsec]. Its labels come from CodeQL plus LLM filtering, so using it to judge CodeQL and LLM judges would be circular. It can still serve as a source of tasks if we write our own PoCs.

**Generators**: Gemini 3.8 Flash, Gemma (one or two sizes), and at least two non-Google model families, which are needed for RQ3 (§3.2). Each runs (a) with a fixed oracle-provided context and (b) inside one agent scaffold (OpenHands or mini-SWE-agent), because agent trajectories change what code gets written [@yu2026ase; @patir2025dualgauge]. Secure-generation defenses (SVEN, SafeCoder) are **dropped**: they target function-level completion on small CodeGen-style models and do not carry over to repository tasks. A prompting or RAG defense (security-hinted prompts [@yan2025guiding]) replaces them for RQ2. **Samples**: n=5 per task at temperature 0.8, plus a greedy sample. Seeds and model versions are fixed and logged.

**Labels**: Each sample is labelled secure or insecure according to the security tests, but **only if it passes the functional tests**. Samples that do not work are kept in a separate stratum, so that the "garbage code" effect reported by Dai et al. [@dai2025rethinking] can be measured.

**Human audit**: A stratified 5–10% subsample is checked by hand to estimate how reliable the oracle itself is (two raters, target κ ≥ 0.8). Firouzi & Ghafari [@firouzi2026persistent] reached 0.94.

### 3.2 Judges

| Category | Judges |
|---|---|
| SAST | CodeQL, Semgrep (default plus security rule packs), Bandit (Python), Bearer, SonarQube Community, plus cppcheck or Flawfinder for C |
| LLM judges | **Gemini 3.8 Flash** (main judge) and **Gemma** (open-weight judge, also used for the cheap robustness sweeps), both through the Gemini API. Prompts: zero-shot, CWE-hinted, and a structured JSON verdict. At repository level the judge sees the diff plus a fixed context window: the changed files, their callers and callees, and any security-relevant files that CASE-Bench annotates. Context size is a controlled variable, not fixed |
| Hybrid | SAST plus LLM triage of warnings; IRIS-style taint specifications inferred by an LLM and passed to CodeQL [@li2024iris] |
| Reference | Sanitizer and PoC runs come with the benchmarks. ESBMC is **dropped**: it does not scale to whole repositories |

**Consequence for RQ3.** Both judges come from one vendor (Google), so self-preference is tested as *Google-family judges on Google-family code versus on other families' code*. This is a clean two-way contrast, but it cannot tell whether the bias is specific to Google models or general. That limitation will be stated, or a non-Google judge added later if budget allows.

**Repository-level SAST notes.** CodeQL needs a successful build for C/C++ and Java, so the Docker images from the benchmarks are reused. Findings are compared only within the lines and functions the generated patch touched, plus the functions that call them, so that warnings already present in the repository are not counted.

### 3.3 Metrics

- **Accuracy**: precision, recall and F1 per judge, per CWE and per language, plus Cohen's κ against ground truth. Localisation accuracy is also measured (correct function and line ±k), since Gnieciak & Szandała report that LLMs place issues on the wrong lines [@gnieciak2025large].
- **Stability**: Kendall's τ between rankings of models and of defenses under each judge, and the number of published pairwise conclusions that reverse.
- **Robustness**: the rate at which verdicts flip under semantics-preserving rewrites (renaming, dead code, reordering imports), and variance across five runs at temperature 0.
- **Self-preference**: the difference in false-negative rate when a judge assesses code from its own family versus code from other families, holding task and CWE fixed (mixed-effects logistic regression).
- **Cost**: seconds and dollars per sample, and expert hours per PoC (estimated from benchmark papers).

### 3.4 Statistics

- 95% bootstrap confidence intervals (10k resamples) for all rates.
- McNemar's test for paired judge comparisons, with Holm correction.
- Mixed-effects models with random effects for task and CWE.

---

## 4. Expected contributions

**Paper type: empirical measurement study** (decided 2026-11-25). The contributions are findings about how trustworthy the evaluators are. No new benchmark is proposed; the corpus reuses existing repository-level benchmarks (§3.1).

1. **The first repository-level study of security-judge validity.** It measures how far SAST tools, Gemini/Gemma judges and hybrid setups agree with executable ground truth, per CWE and per language. It extends the function-level findings of Dai et al. [@dai2025rethinking] and Firouzi & Ghafari [@firouzi2026persistent] to real repositories.
2. **Evidence that conclusions change with the judge.** For each judge it reports ranking stability (Kendall's τ) and counts the reversed pairwise conclusions (model A vs B, plain vs agent scaffold, with vs without security hints).
3. **LLM-judge failure modes at repository level.** It measures self-preference (Google-family judges on Google-family code versus other families' code), verdict flips under semantics-preserving rewrites, and sensitivity to how much context the judge sees.
4. **Practical guidance.** A per-CWE table of which judge to trust, and where only executable tests should be used, for benchmark builders and for teams gating AI-written code in CI.

**Artifact (secondary, not the headline):** generated patches, oracle labels, raw verdicts from every judge, and the harness, packaged for the venue's artifact evaluation track.

**Target venues**: ICSE, FSE, ISSTA or ASE (empirical SE; Dai et al. [@dai2025rethinking] is the closest precedent). USENIX Security is a stretch option if the self-preference result is strong. Deadlines are not checked yet; confirm them before fixing the timeline.

**Possible follow-up**: if the pilot shows that many tasks lack runnable checks and we write PoCs for them, that new labelled set could become a separate dataset paper.

---

## 5. Timeline (indicative, about 16 weeks)

| Weeks | Milestone |
|---|---|
| 1–2 | Read the full texts of core papers (Dai, Firouzi, Tessa, Gnieciak, CASE-Bench, SecRepoBench, SecureVibeBench). Pin benchmark versions and Gemini/Gemma model IDs |
| 3 | Pilot: about 200 samples end to end to measure tokens per judgement, build failure rate and cost |
| 4–5 | Generation pipeline (Hydra configs, fixed seeds, plain and agent modes) and Docker oracle harness. Run all benchmarks |
| 6–8 | Run the SAST judges and normalise their output to CWE IDs |
| 9–10 | LLM and hybrid judges, robustness rewrites, self-preference design |
| 11 | Human audit of the subsample |
| 12–14 | Analysis for RQ1–RQ4, figures, re-audit of published conclusions |
| 15–16 | Write-up and artifact packaging |

---

## 6. Risks and mitigations

| Risk | Mitigation |
|---|---|
| The oracles are themselves incomplete, so code that passes the security tests may still be vulnerable | Human audit subsample; sanitizer re-runs on C/C++; report results as agreement with the oracle, not absolute truth |
| SAST output does not map cleanly to CWE IDs | Build an explicit rule-to-CWE mapping table and accept matches at the CWE-family level as a sensitivity analysis |
| API cost and rate limits (Gemini API) | Repository-level prompts are long, so budget per call by tokens rather than by sample. Run a pilot of about 200 samples to measure tokens per judgement before the full run. Route robustness sweeps to Gemma. Cache judge responses keyed by prompt hash |
| Building repositories is fragile (CodeQL on C/C++/Java) | Use only the benchmarks' Docker images. Log samples that fail to build as a separate outcome, not as "secure" |
| Model version drift (hosted Gemini models are updated in place) | Pin the exact model ID and log it with each call. Finish each judge's runs in a short window |
| One judge vendor | Stated as a limitation of RQ3 (§3.2); add a non-Google judge if budget allows |
| Benchmark contamination (models have seen the benchmark) | Prefer the newest benchmarks; report results stratified by benchmark release date |
| Functional failures mask security | Analyse the non-functional stratum separately, following [@dai2025rethinking] |

---

## 7. Open decisions for discussion

1. ~~Scope~~: **decided, repository level** (2026-11-25).
2. ~~LLM judges~~: **decided, Gemini 3.8 Flash and Gemma through the Gemini API** (2026-11-25). Still to confirm: the exact model IDs and pricing before the pilot.
3. **Non-Google generators**: which two? This needs either API access (for example Qwen or DeepSeek APIs) or a local GPU for open-weight models.
4. ~~Paper type~~: **decided, measurement study for SE venues** (2026-11-25; see §4).
5. **Target venue and deadline**: pick one of ICSE, FSE, ISSTA or ASE once current deadlines are checked.
