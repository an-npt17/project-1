# Literature Review: Security Weaknesses in LLM-Generated Code and How We Measure Them

**Zotero collection**: `Research-AICodeSecurity-2026-11` (55 items; sub-collections Core Papers, Methods, Baselines, Applications, To-Read)
**Citation keys**: `references.bib` in this folder
**Date**: 2026-11-25
**Basis**: abstracts of all 55 papers, with full-text spot checks on Dai et al. 2025, Firouzi & Ghafari 2026 and Gnieciak & Szandała 2025. The other papers have not been read in full yet; claims about them come from their abstracts.

---

## 1. Scope

This review covers three connected questions:

1. **Prevalence**: how often LLM-generated code contains security weaknesses, and of which kinds (CWE classes).
2. **Measurement**: how those weaknesses are detected. The options are rule-based SAST tools (CodeQL, Semgrep, Bandit, SonarQube, Snyk, Bearer), LLM-based detection or judging, formal verification (ESBMC, Z3) and executable exploit or PoC tests.
3. **Mitigation**: which methods try to make generated code more secure (fine-tuning, prefix tuning, constrained decoding, prompting, RAG, agentic repair), and whether their reported gains hold up under stricter measurement.

The second question is the focus. Nearly every prevalence figure and every mitigation result in this literature depends on which tool judged the code, and the papers below show that these judges disagree widely.

---

## 2. Prevalence: LLM-generated code is often insecure

### 2.1 First-generation studies (2021–2023)

- **Pearce et al.** [@pearce2021asleep] ran 89 CWE Top-25 scenarios through Copilot (1,689 programs) and found about **40% vulnerable**, using CodeQL plus manual review. Most later work builds on this scenario design.
- **Majdinasab et al.** [@majdinasab2023assessing] replicated the Python part with newer Copilot and CodeQL versions. Vulnerable suggestions fell from **36.5% to 27.3%** but did not go away.
- **Khoury et al.** [@khoury2023secure] found that ChatGPT knows about vulnerabilities but often produces code that is not robust to attacks.
- **Asare et al.** [@asare2022github] re-created real human vulnerability-introducing contexts. Copilot reproduced the vulnerable code **33%** of the time and the fix 25%, so it was "not as bad as humans".
- **Hamer et al.** [@hamer2024another] compared ChatGPT with StackOverflow on 108 Java snippets (CodeQL). ChatGPT produced **20% fewer** vulnerabilities, but both sources were unsafe.

### 2.2 Large-scale and in-the-wild studies (2023–2026)

- **FormAI / FormAI-v2** [@tihanyi2023formai; @tihanyi2024secure] generated 112k and then 331k C programs and labelled them with the ESBMC bounded model checker. They found **51.2%** (GPT-3.5) and **at least 62.1%** (nine LLMs) vulnerable, with small differences between models.
- **Fu et al.** [@fu2023security] studied 733 Copilot, CodeWhisperer and Codeium snippets found in real GitHub projects. **29.5% of Python and 24.2% of JavaScript** snippets had weaknesses across 43 CWEs. Copilot Chat fixed up to 55.5% of them when given SAST warnings.
- **Cotroneo et al.** [@cotroneo2025human] compared more than 500k human-written and LLM-written Python and Java samples. AI code is simpler but contains **more high-risk vulnerabilities**.
- **Morkonda et al.** [@morkonda2026security] found that all seven LLMs they tested produced vulnerabilities, mostly of critical or high severity.
- **Broken by Default** [@blain2026broken] verified 3,500 artifacts with Z3. **55.8%** contained a vulnerability, and 1,055 findings were formally proven. Explicit security instructions lowered the rate by only 4 points.
- **Vallez et al.** [@vallez2025model] showed that recent open-weight models still fail the earliest published scenarios. They propose Prompt Exposure and Model Exposure severity scores.

### 2.3 Agents, repositories and iteration

- **APR patches on SWE-bench** [@sajadi2025safe]: Llama 3.3 introduced 135 confirmed vulnerabilities, against 12 in the developer-written patches for the same issues. All four agent frameworks tested also introduced vulnerabilities.
- **Iterative refinement** [@shukla2025security]: critical vulnerabilities rose **37.6% after five "improvement" rounds**.
- **Multi-turn work** [@rawal2025benchmarking]: the rate of correct-and-secure output dropped **20–27%** from single-turn to multi-turn, and was worse again for code-diff generation.
- **Repository context** [@yu2026ase]: context chosen for functionality raised the functional pass rate by up to 8.2 pp but the secure pass rate by at most 3.7 pp. Coding agents looked at the relevant safeguard code in only 27–36% of trajectories.
- **Agent benchmarks**: SecureVibeBench [@chen2025securevibebench] found the best agent correct and secure on only **23.8%** of tasks. SecRepoBench [@shen2025secrepobench] found agents beat standalone LLMs, while DualGauge [@patir2025dualgauge] found no model above **15%** joint success and gains that depended on the agent scaffold.

### 2.4 Effect on human developers

- **Perry et al.** [@perry2022users]: participants with an AI assistant wrote **less secure** code and were **more confident** that it was secure.
- **Sandoval et al.** [@sandoval2022lost] (N=58, C): AI-assisted participants produced critical bugs at a rate no more than 10% above the control group, so the effect was small in that setting.

**Takeaway.** Reported vulnerability rates range from **about 25% to 62%**. Most of that spread comes from differences in language, task design and, above all, the detector used, rather than from differences between models. FormAI-v2 reports small model-to-model differences under a single verifier.

---

## 3. Measurement: who judges whether code is secure?

This is the least settled part of the field, and the one that matters most for the project.

### 3.1 SAST tools as evaluators

| Evidence | Finding |
|---|---|
| Esposito et al. [@esposito2024extensive] (Java, 1.5M test executions) | SAST tools have **high precision but low recall** and cover only a narrow range of vulnerability types |
| Lipp et al. [@lipp2022empirical] (C, ISSTA'22) | **Not read yet**: Zotero has no PDF or abstract (paywalled). Get it through library access before citing any finding. |
| Li et al. [@li2023comparison] (Java, FSE'23) | **Not read yet**: Zotero has no PDF or abstract (paywalled). Get it through library access before citing any finding. |
| Charoenwet et al. [@charoenwet2024empirical] (C/C++, 815 vulnerability-contributing commits) | One SAST tool flags 52% of the commits. **76%** of warnings in vulnerable functions are unrelated to the vulnerability, and 22% of commits go undetected |
| Croft et al. [@croft2021empirical] | Rule-based SAST and learned vulnerability prediction detect about equally well, and the two are hard to combine |

### 3.2 SAST tools disagree on LLM-generated code specifically

- **Dai et al.** [@dai2025rethinking] (full text checked): on the same generated code, **CodeQL scores nearly 100% secure while Bearer gives about 65% and Bandit about 75%**. Secure-generation techniques often "remove vulnerable lines" or emit **garbage code**, which looks secure to SAST but does not work. Several techniques perform **more than 50% worse** than the base model once functionality is also checked.
- **Firouzi & Ghafari** [@firouzi2026persistent] (full text checked): built a human ground truth for 1,080 samples (Cohen's κ = 0.94). **61%** were actually secure, but Semgrep said 60% and CodeQL 80%. The aggregate numbers look close, but per-sample agreement with the ground truth was only **65% (Semgrep) and 61% (CodeQL)**.
- **Tessa et al.** [@tessa2026secure]: static analyzers **overestimate security by 7–21×**, and 37–60% of "secure" outputs do not work. Under adversarial prompts, the true secure-and-functional rate falls to **3–17%** for SVEN, SafeCoder and PromSec.
- **Broken by Default** [@blain2026broken]: six industry tools together miss **97.8%** of the findings that Z3 proved.

### 3.3 LLMs as detectors or judges

- **In favour**: Gnieciak & Szandała [@gnieciak2025large] tested 10 C# projects with 63 vulnerabilities. LLMs reached **F1 0.75–0.80** against **0.26–0.55** for SonarQube, CodeQL and Snyk, mainly through higher recall. However, they produced more false positives and placed issues on the wrong line or column. The authors recommend a **hybrid pipeline**.
- **IRIS** [@li2024iris]: GPT-4 infers taint specifications for CodeQL. On CWE-Bench-Java it detects **55 of 120** vulnerabilities against 27 for CodeQL alone.
- **Against**: Ullah et al. [@ullah2023llms] found LLM verdicts non-deterministic, with unfaithful reasoning. Renaming variables flips **17–26%** of answers. PrimeVul [@ding2024vulnerability] reports **68% F1 on BigVul but only 3% on PrimeVul**, with GPT-4 close to random under strict settings.
- **Purpose-built detector**: DeVAIC [@cotroneo2024devaic] is a regex-rule detector for incomplete AI-generated Python snippets covering 35 OWASP-related CWEs. It reports **94% F1** at 0.14 s per snippet, but was evaluated on its authors' own labelled set.
- **Self-judging**: in Broken by Default, models flagged their own vulnerable output **78.7%** of the time in review mode, yet produced it 55.8% of the time by default. Knowing about a weakness does not stop a model from writing it, which the To-Read SoK [@patir2026sok] calls the knowledge–actuation gap.
- **Benchmarks that use LLM judges**: SafeGenBench [@li2025safegenbench] combines SAST with an LLM judge, and SecCodeBench-V2 [@chen2026seccodebench] uses an LLM judge where no deterministic PoC exists.

### 3.4 Moving to executable and outcome-based oracles

Newer benchmarks replace static judging with **runnable tests or exploits**: CWEval [@peng2025cweval], CodeSecEval [@wang2024secure], SeCodePLT [@nie2024secodeplt], BaxBench [@vero2025baxbench] (end-to-end exploits succeed on about 50% of working backends), CodeGuard+ [@fu2024constrained], RealSec-bench [@wang2026realsec], CASE-Bench [@yu2026ase] and SecCodeBench-V2 [@chen2026seccodebench]. Earlier prompt-only datasets (SecurityEval [@siddiq2022securityeval], LLMSecEval [@tony2023llmseceval], SALLM [@siddiq2023sallm], CodeLMSec [@hajipour2023codelmsec], CyberSecEval [@bhatt2023purple]) depend on SAST or pattern matching. CWEval reports that those earlier evaluations were seriously inaccurate.

**Takeaway.** Executable oracles are more accurate but expensive to build and **cover only some CWEs**. Some weaknesses, such as hardcoded secrets, weak randomness and missing authorization, are hard to turn into a PoC. That is why SAST and LLM judges remain in use, and why it matters how far each one can be trusted.

---

## 4. Mitigation methods

| Family | Representative work | Reported gain | Caveat from stricter evaluation |
|---|---|---|---|
| Prefix or controlled generation | SVEN [@he2023large] | Large security gains (CodeQL) | Hurts functionality [@fu2024constrained]; fails under adversarial prompts [@tessa2026secure] |
| Instruction tuning | SafeCoder [@he2024instruction] | About 30% better security, utility kept | Same audits as above [@tessa2026secure; @dai2025rethinking] |
| Constrained decoding | CodeGuard+ [@fu2024constrained] | Beats prefix tuning, no training data needed | — |
| Prompting | RCI [@tony2024prompting]; self-generated hints [@yan2025guiding] | Fewer weaknesses; directive hints work best | Security guidelines can break compilation [@wang2026realsec] |
| RAG | RESCUE [@shi2025rescue]; SecGent [@mamun2026secure] | +4.8 SecurePass@1; FS@1 92.1% on Sonnet | RAG improves functionality more than security [@wang2026realsec] |
| Agentic or threat modelling | SecAwareCoder [@wang2024secure] | Better Pass@1 and security | Effect depends on scaffold [@patir2025dualgauge; @rawal2025benchmarking] |
| SAST feedback for repair | Copilot Chat [@fu2023security]; raw tool feedback [@yan2025guiding] | Up to 55.5% of issues fixed | Inherits SAST blind spots (§3.2) |

---

## 5. Gap analysis

### Gap 1: No systematic study of evaluator validity on LLM-generated code (measurement gap)
The evidence is scattered: one paper with three SAST tools and an LLM (Dai), one with two SAST tools and human labels (Firouzi), one with SAST against Z3 (Broken by Default), and one LLM-vs-SAST comparison on human-written C# (Gnieciak). **No study puts several SAST tools, several LLM judges and hybrid setups against the same executable ground truth across languages and CWEs.** Nobody has measured how much model or defense **rankings** change when the judge changes. Dai and Tessa suggest the rankings change a great deal.

### Gap 2: LLM-as-judge for code security has not been characterised (methodological gap)
LLM judges are already used inside benchmarks (SafeGenBench, SecCodeBench-V2), yet their known failure modes are untested in that setting: non-determinism, renaming sensitivity (Ullah), self-preference when judging their own output, and wrong localisation (Gnieciak). The 78.7% self-review figure suggests models may rate their own code differently from other models' code, but no study has isolated this effect.

### Gap 3: Coverage and cost of oracles (benchmark gap)
Executable oracles cover a subset of CWEs, and SAST has a different blind spot for each CWE. There is no **per-CWE map of which oracle to trust**, and no estimate of the cost (expert hours, compute) of building a PoC versus the error it removes. That makes it hard to design cheaper evaluations that are still valid.

### Secondary gaps (noted, not prioritised)
- Most studies use Python, C and Java. Go, Rust, C# and JavaScript backends are under-studied (SoK [@wu2025sok]).
- Long-horizon agent sessions combine multi-turn degradation [@rawal2025benchmarking] with repository context effects [@yu2026ase], but no study looks at both together.

---

## 6. Candidate research questions

- **RQ1**: On LLM-generated code with executable ground truth, how well does each SAST tool and each LLM judge agree with the truth, broken down by CWE and by language?
- **RQ2**: How stable are leaderboards of models and secure-generation defenses when the judge changes (measured with Kendall's τ), and which published conclusions reverse?
- **RQ3**: Do LLM judges favour their own code, and are their verdicts robust to semantics-preserving rewrites?
- **RQ4**: Can a hybrid judge (SAST plus LLM triage, or LLM-inferred specifications in the style of IRIS) match the accuracy of executable oracles on CWEs that lack a PoC, at a fraction of the cost?

These questions are developed in `research-proposal.md`.
