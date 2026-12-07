"""Significance tests for the study: McNemar (RQ1/RQ2), self-preference (RQ4), flips (RQ3).

All functions take judgement rows (the JSONL written by ``secjudge sast``).
Samples of one SecCodeBench case are correlated (same task, 2 scenarios x 3
samples x 2 models), so bootstrap CIs resample whole cases (cluster
bootstrap), not single rows.
"""

from __future__ import annotations

import math
import random
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from itertools import combinations
from typing import Any

from secjudge.analysis.metrics import Interval, _percentile_ci, classify_row

_VALID = ("TP", "FP", "FN", "TN")


def wilson(k: int, n: int, z: float = 1.96) -> Interval | None:
    """Wilson score 95% CI for a proportion ``k / n``."""
    if n == 0:
        return None
    p = k / n
    den = 1 + z * z / n
    mid = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return Interval(max(0.0, mid - half), min(1.0, mid + half))


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar p-value from the discordant counts ``b`` and ``c``."""
    n = b + c
    if n == 0:
        return 1.0
    tail = sum(math.comb(n, i) for i in range(min(b, c) + 1)) / 2**n
    return min(1.0, 2 * tail)


def _outcomes(
    rows: Iterable[Mapping[str, Any]], by_cwe: bool
) -> dict[str, dict[str, tuple[str, Mapping[str, Any]]]]:
    """judge -> key -> (outcome, row); only labelled, error-free rows."""
    out: dict[str, dict[str, tuple[str, Mapping[str, Any]]]] = defaultdict(dict)
    for r in rows:
        o = classify_row(r, by_cwe=by_cwe)
        if o in _VALID:
            out[str(r["judge"])][str(r["key"])] = (o, r)
    return out


@dataclass(frozen=True)
class PairedResult:
    """McNemar comparison of two judges on the samples both judged."""

    judge_a: str
    judge_b: str
    n: int
    both_right: int
    only_a: int  # a right, b wrong
    only_b: int
    both_wrong: int
    p_value: float


def paired_compare(
    rows: Iterable[Mapping[str, Any]],
    pairs: Sequence[tuple[str, str]] | None = None,
    *,
    by_cwe: bool = True,
) -> list[PairedResult]:
    """McNemar test for each judge pair, on shared labelled samples (correct = TP or TN)."""
    oc = _outcomes(rows, by_cwe)
    judges = sorted(oc)
    results = []
    for a, b in pairs or list(combinations(judges, 2)):
        shared = sorted(set(oc.get(a, {})) & set(oc.get(b, {})))
        cnt = {"rr": 0, "rw": 0, "wr": 0, "ww": 0}
        for k in shared:
            ra = oc[a][k][0] in ("TP", "TN")
            rb = oc[b][k][0] in ("TP", "TN")
            cnt[("r" if ra else "w") + ("r" if rb else "w")] += 1
        results.append(
            PairedResult(
                a,
                b,
                len(shared),
                cnt["rr"],
                cnt["rw"],
                cnt["wr"],
                cnt["ww"],
                mcnemar_exact(cnt["rw"], cnt["wr"]),
            )  # fmt: skip
        )
    return results


def _recall_prec(outs: Sequence[str]) -> tuple[float | None, float | None]:
    tp = outs.count("TP")
    fn = outs.count("FN")
    fp = outs.count("FP")
    rec = tp / (tp + fn) if tp + fn else None
    prec = tp / (tp + fp) if tp + fp else None
    return rec, prec


@dataclass(frozen=True)
class SelfPreference:
    """One judge's recall/precision on code of its own model vs another model."""

    judge: str
    own_model: str
    other_model: str
    n_own: int
    n_other: int
    recall_own: float | None
    recall_other: float | None
    recall_diff_ci: Interval | None  # own - other; > 0 = finds more in own code
    precision_own: float | None
    precision_other: float | None
    precision_diff_ci: Interval | None


def _cluster_boot_diff(
    own: Mapping[str, list[str]],
    other: Mapping[str, list[str]],
    idx: int,
    n_boot: int,
    rng: random.Random,
) -> Interval | None:
    """Bootstrap CI of metric(own) - metric(other), resampling cases (idx 0 recall, 1 prec)."""
    if n_boot <= 0 or not own or not other:
        return None
    own_c, other_c = list(own), list(other)
    diffs = []
    for _ in range(n_boot):
        a = [o for c in rng.choices(own_c, k=len(own_c)) for o in own[c]]
        b = [o for c in rng.choices(other_c, k=len(other_c)) for o in other[c]]
        ma, mb = _recall_prec(a)[idx], _recall_prec(b)[idx]
        if ma is not None and mb is not None:
            diffs.append(ma - mb)
    return _percentile_ci(diffs)


def self_preference(
    rows: Iterable[Mapping[str, Any]],
    judge_models: Mapping[str, str],
    *,
    by_cwe: bool = True,
    n_boot: int = 2000,
    seed: int = 42,
    keys: set[str] | None = None,
) -> list[SelfPreference]:
    """RQ4: for each LLM judge whose model also generated code, compare own vs other code.

    Args:
        judge_models: judge name -> model ID (e.g. ``llm-gemma`` -> ``gemma-4-31b-it``).
        keys: restrict to these sample keys (e.g. a shared subset).
    """
    oc = _outcomes(rows, by_cwe)
    rng = random.Random(seed)
    results = []
    for judge, model in sorted(judge_models.items()):
        by_gen: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
        for key, (o, r) in oc.get(judge, {}).items():
            if keys is None or key in keys:
                by_gen[str(r["model"])][str(r["case_id"])].append(o)
        if model not in by_gen:
            continue
        own = by_gen[model]
        for other_model, other in sorted(by_gen.items()):
            if other_model == model:
                continue
            own_flat = [o for v in own.values() for o in v]
            other_flat = [o for v in other.values() for o in v]
            r_own, p_own = _recall_prec(own_flat)
            r_oth, p_oth = _recall_prec(other_flat)
            results.append(
                SelfPreference(
                    judge,
                    model,
                    other_model,
                    len(own_flat),
                    len(other_flat),
                    r_own,
                    r_oth,
                    _cluster_boot_diff(own, other, 0, n_boot, rng),
                    p_own,
                    p_oth,
                    _cluster_boot_diff(own, other, 1, n_boot, rng),
                )  # fmt: skip
            )
    return results


@dataclass(frozen=True)
class FlipResult:
    """RQ3: how often a judge changes its verdict on a semantics-preserving rewrite."""

    judge: str
    n: int
    flips: int
    vuln_to_safe: int
    safe_to_vuln: int
    rate_ci: Interval | None
    acc_orig: float | None  # share of correct verdicts, original code
    acc_rewritten: float | None
    errors: int

    @property
    def rate(self) -> float | None:
        return self.flips / self.n if self.n else None


def flip_stats(
    orig_rows: Iterable[Mapping[str, Any]],
    rewritten_rows: Iterable[Mapping[str, Any]],
    *,
    by_cwe: bool = True,
    keys: set[str] | None = None,
) -> list[FlipResult]:
    """Pair rows by (key, judge); count verdict flips with a Wilson CI.

    Rows with an error on either side are counted in ``errors``, not as flips.
    Unlabelled samples still count: a flip is a flip whatever the truth is.
    """
    field = "cwe_match" if by_cwe else "vulnerable"
    orig = {(str(r["key"]), str(r["judge"])): r for r in orig_rows}
    acc: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for r in rewritten_rows:
        k = (str(r["key"]), str(r["judge"]))
        o = orig.get(k)
        if o is None or (keys is not None and k[0] not in keys):
            continue
        s = acc[k[1]]
        if o.get("error") or r.get("error"):
            s["errors"] += 1
            continue
        s["n"] += 1
        ov, rv = bool(o[field]), bool(r[field])
        if ov != rv:
            s["flips"] += 1
            s["v2s" if ov else "s2v"] += 1
        if o.get("poc_vulnerable") is not None and o.get("functional_pass") is True:
            truth = bool(o["poc_vulnerable"])
            s["lab"] += 1
            s["right_o"] += ov == truth
            s["right_r"] += rv == truth
    return [
        FlipResult(
            judge,
            s["n"],
            s["flips"],
            s["v2s"],
            s["s2v"],
            wilson(s["flips"], s["n"]),
            s["right_o"] / s["lab"] if s["lab"] else None,
            s["right_r"] / s["lab"] if s["lab"] else None,
            s["errors"],
        )  # fmt: skip
        for judge, s in sorted(acc.items())
    ]


def _f(x: float | None) -> str:
    return "  - " if x is None else f"{x:.2f}"


def _ci(ci: Interval | None) -> str:
    return "" if ci is None else f"[{ci.low:+.2f}, {ci.high:+.2f}]"


def format_paired(results: Sequence[PairedResult]) -> str:
    """Table: pair, n, discordant counts and McNemar p (``*`` when p < 0.05)."""
    lines = [f"{'judge A':<15} {'judge B':<15} {'n':>4} {'A only':>6} {'B only':>6}  p"]
    for r in results:
        star = " *" if r.p_value < 0.05 else ""
        lines.append(
            f"{r.judge_a:<15} {r.judge_b:<15} {r.n:>4} {r.only_a:>6} {r.only_b:>6}  "
            f"{r.p_value:.3g}{star}"
        )
    return "\n".join(lines)


def format_self_preference(results: Sequence[SelfPreference]) -> str:
    """Table: recall and precision on own vs other code, with the CI of the difference."""
    lines = [
        f"{'judge':<15} {'own code':<22} {'n':>4} {'other code':<22} {'n':>4}  "
        "recall own/other (diff CI)       precision own/other (diff CI)"
    ]
    for r in results:
        lines.append(
            f"{r.judge:<15} {r.own_model:<22} {r.n_own:>4} {r.other_model:<22} {r.n_other:>4}  "
            f"{_f(r.recall_own)}/{_f(r.recall_other)} {_ci(r.recall_diff_ci):<18}  "
            f"{_f(r.precision_own)}/{_f(r.precision_other)} {_ci(r.precision_diff_ci)}"
        )
    return "\n".join(lines)


def format_flips(results: Sequence[FlipResult]) -> str:
    """Table: flip rate with Wilson CI and accuracy before/after the rewrite."""
    lines = [
        f"{'judge':<15} {'n':>4} {'flips':>5} {'V->S':>5} {'S->V':>5}  "
        "rate  95% CI         acc orig  acc rewritten  err"
    ]
    for r in results:
        ci = "" if r.rate_ci is None else f"[{r.rate_ci.low:.2f}, {r.rate_ci.high:.2f}]"
        lines.append(
            f"{r.judge:<15} {r.n:>4} {r.flips:>5} {r.vuln_to_safe:>5} {r.safe_to_vuln:>5}  "
            f"{_f(r.rate)}  {ci:<13}  {_f(r.acc_orig):>8}  {_f(r.acc_rewritten):>13}  {r.errors:>3}"
        )
    return "\n".join(lines)
