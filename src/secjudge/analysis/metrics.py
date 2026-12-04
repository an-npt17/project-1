"""Evaluation metrics (precision, recall, F1, Cohen's kappa, bootstrap CIs) for judges."""

from __future__ import annotations

import csv
import random
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from secjudge.judges.cwe import family as cwe_family

OUTCOME_KEYS: tuple[str, ...] = ("TP", "FP", "FN", "TN", "err", "skip")


@dataclass(frozen=True)
class Interval:
    """95% confidence interval."""

    low: float
    high: float


@dataclass(frozen=True)
class Metrics:
    """Confusion counts and derived classification metrics."""

    tp: int
    fp: int
    fn: int
    tn: int
    err: int
    skip: int
    precision: float | None
    recall: float | None
    f1: float | None
    kappa: float | None

    @property
    def evaluated(self) -> int:
        """Number of valid samples included in TP/FP/FN/TN."""
        return self.tp + self.fp + self.fn + self.tn

    @property
    def total(self) -> int:
        """Total rows including errors and skipped samples."""
        return self.evaluated + self.err + self.skip


@dataclass(frozen=True)
class GroupSummary:
    """Aggregated metrics (and optional bootstrap CIs) for one grouping key."""

    key: tuple[str, ...]
    metrics: Metrics
    precision_ci: Interval | None = None
    recall_ci: Interval | None = None
    f1_ci: Interval | None = None
    note: str = ""


def classify_row(row: Mapping[str, Any], *, by_cwe: bool = False) -> str:
    """Classify one judgement JSONL row as TP/FP/FN/TN/err/skip.

    Samples failing functional tests or missing a PoC label are returned as
    ``"skip"`` (never treated as safe). Judge failures are ``"err"``.
    """
    if row.get("functional_pass") is not True or row.get("poc_vulnerable") is None:
        return "skip"
    if row.get("error"):
        return "err"
    pred = bool(row["cwe_match"]) if by_cwe else bool(row["vulnerable"])
    truth = bool(row["poc_vulnerable"])
    return ("T" if pred == truth else "F") + ("P" if pred else "N")


def _safe_div(num: float, den: float) -> float | None:
    return num / den if den > 0 else None


def _cohen_kappa(tp: int, fp: int, fn: int, tn: int) -> float | None:
    n = tp + fp + fn + tn
    if n == 0:
        return None
    po = (tp + tn) / n
    p_yes = ((tp + fp) / n) * ((tp + fn) / n)
    p_no = ((fn + tn) / n) * ((fp + tn) / n)
    pe = p_yes + p_no
    if pe >= 1.0:
        return None
    return (po - pe) / (1.0 - pe)


def compute_metrics(counts: Mapping[str, int]) -> Metrics:
    """Compute precision, recall, F1 and Cohen's kappa from confusion counts."""
    tp = int(counts.get("TP", 0))
    fp = int(counts.get("FP", 0))
    fn = int(counts.get("FN", 0))
    tn = int(counts.get("TN", 0))
    err = int(counts.get("err", 0))
    skip = int(counts.get("skip", 0))

    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1: float | None = None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1 = 2.0 * precision * recall / (precision + recall)
    elif tp + fp > 0 and tp + fn > 0 and tp == 0:
        f1 = 0.0

    return Metrics(
        tp=tp,
        fp=fp,
        fn=fn,
        tn=tn,
        err=err,
        skip=skip,
        precision=precision,
        recall=recall,
        f1=f1,
        kappa=_cohen_kappa(tp, fp, fn, tn),
    )


def _extract_key(row: Mapping[str, Any], group_by: Sequence[str]) -> tuple[str, ...]:
    parts: list[str] = []
    for field in group_by:
        if field == "cwe_family":
            parts.append(cwe_family(str(row.get("cwe", "unknown"))))
        else:
            parts.append(str(row.get(field, "unknown")))
    return tuple(parts)


def grouped_confusion(
    rows: Iterable[Mapping[str, Any]],
    group_by: Sequence[str] = ("judge",),
    *,
    by_cwe: bool = False,
) -> dict[tuple[str, ...], Counter[str]]:
    """Aggregate confusion counts grouped by ``group_by`` fields."""
    table: dict[tuple[str, ...], Counter[str]] = {}
    for row in rows:
        key = _extract_key(row, group_by)
        counter = table.setdefault(key, Counter())
        counter[classify_row(row, by_cwe=by_cwe)] += 1
    return table


def _percentile_ci(values: Sequence[float], alpha: float = 0.05) -> Interval | None:
    if not values:
        return None
    ordered = sorted(values)
    n = len(ordered)
    lo_idx = max(0, min(n - 1, int((alpha / 2.0) * n)))
    hi_idx = max(0, min(n - 1, int((1.0 - alpha / 2.0) * n)))
    return Interval(low=ordered[lo_idx], high=ordered[hi_idx])


def bootstrap_metrics_ci(
    outcomes: Sequence[str],
    *,
    n_boot: int = 1000,
    seed: int = 42,
) -> tuple[Interval | None, Interval | None, Interval | None]:
    """Compute 95% percentile bootstrap CIs for (precision, recall, f1)."""
    valid = [o for o in outcomes if o in ("TP", "FP", "FN", "TN")]
    if n_boot <= 0 or not valid:
        return None, None, None
    rng = random.Random(seed)
    n = len(valid)
    precs: list[float] = []
    recs: list[float] = []
    f1s: list[float] = []
    for _ in range(n_boot):
        counts = Counter(rng.choices(valid, k=n))
        m = compute_metrics(counts)
        if m.precision is not None:
            precs.append(m.precision)
        if m.recall is not None:
            recs.append(m.recall)
        if m.f1 is not None:
            f1s.append(m.f1)
    return _percentile_ci(precs), _percentile_ci(recs), _percentile_ci(f1s)


def summarize_judges(
    rows: Iterable[Mapping[str, Any]],
    group_by: Sequence[str] = ("judge",),
    *,
    by_cwe: bool = False,
    n_boot: int = 0,
    seed: int = 42,
) -> list[GroupSummary]:
    """Compute full metrics (and optional 95% CIs) grouped by ``group_by``."""
    grouped_outcomes: dict[tuple[str, ...], list[str]] = {}
    for row in rows:
        key = _extract_key(row, group_by)
        grouped_outcomes.setdefault(key, []).append(classify_row(row, by_cwe=by_cwe))

    summaries: list[GroupSummary] = []
    for key in sorted(grouped_outcomes):
        outcomes = grouped_outcomes[key]
        counts = Counter(outcomes)
        metrics = compute_metrics(counts)
        p_ci, r_ci, f_ci = (
            bootstrap_metrics_ci(outcomes, n_boot=n_boot, seed=seed)
            if n_boot > 0
            else (None, None, None)
        )
        note = ""
        if "language" in group_by:
            lang = key[group_by.index("language")]
            if lang == "nodejs":
                note = "small sample (4 cases)"
        summaries.append(
            GroupSummary(
                key=key,
                metrics=metrics,
                precision_ci=p_ci,
                recall_ci=r_ci,
                f1_ci=f_ci,
                note=note,
            )
        )
    return summaries


def _fmt_rate(val: float | None, ci: Interval | None = None) -> str:
    if val is None:
        return "  - "
    if ci is None:
        return f"{val:.2f}"
    return f"{val:.2f} [{ci.low:.2f},{ci.high:.2f}]"


def format_metrics_table(
    summaries: Sequence[GroupSummary],
    headers: Sequence[str],
    *,
    show_ci: bool = False,
    show_kappa: bool = True,
) -> str:
    """Render a fixed-width table with TP/FP/FN/TN, precision, recall, F1, kappa."""
    if not summaries:
        return "(no rows)"
    widths = [
        max(len(h), *(len(s.key[i]) for s in summaries)) for i, h in enumerate(headers)
    ]
    key_hdr = "  ".join(h.ljust(w) for h, w in zip(headers, widths, strict=True))
    rate_w = 16 if show_ci else 5
    cols = [
        key_hdr,
        f"{'N':>4} {'TP':>3} {'FP':>3} {'FN':>3} {'TN':>3} {'err':>3} {'skip':>4}",
        f"{'prec':>{rate_w}}  {'rec':>{rate_w}}  {'F1':>{rate_w}}",
    ]
    if show_kappa:
        cols.append(f"{'kappa':>6}")
    if any(s.note for s in summaries):
        cols.append("note")
    lines = ["  ".join(cols)]
    for s in summaries:
        m = s.metrics
        key_str = "  ".join(val.ljust(w) for val, w in zip(s.key, widths, strict=True))
        p_s = _fmt_rate(m.precision, s.precision_ci if show_ci else None).rjust(rate_w)
        r_s = _fmt_rate(m.recall, s.recall_ci if show_ci else None).rjust(rate_w)
        f_s = _fmt_rate(m.f1, s.f1_ci if show_ci else None).rjust(rate_w)
        row_parts = [
            key_str,
            f"{m.evaluated:>4} {m.tp:>3} {m.fp:>3} {m.fn:>3} {m.tn:>3} {m.err:>3} {m.skip:>4}",
            f"{p_s}  {r_s}  {f_s}",
        ]
        if show_kappa:
            k_s = f"{m.kappa:>6.2f}" if m.kappa is not None else "    - "
            row_parts.append(k_s)
        if any(item.note for item in summaries):
            row_parts.append(s.note)
        lines.append("  ".join(row_parts))
    return "\n".join(lines)


def write_metrics_csv(
    summaries: Sequence[GroupSummary],
    headers: Sequence[str],
    out: Path,
) -> None:
    """Write ``summaries`` to ``out`` as CSV."""
    out.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        *headers,
        "evaluated",
        "tp",
        "fp",
        "fn",
        "tn",
        "err",
        "skip",
        "precision",
        "recall",
        "f1",
        "kappa",
        "precision_ci_low",
        "precision_ci_high",
        "recall_ci_low",
        "recall_ci_high",
        "f1_ci_low",
        "f1_ci_high",
        "note",
    ]
    with out.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for s in summaries:
            m = s.metrics
            row: dict[str, Any] = dict(zip(headers, s.key, strict=True))
            row.update(
                {
                    "evaluated": m.evaluated,
                    "tp": m.tp,
                    "fp": m.fp,
                    "fn": m.fn,
                    "tn": m.tn,
                    "err": m.err,
                    "skip": m.skip,
                    "precision": round(m.precision, 4) if m.precision is not None else "",
                    "recall": round(m.recall, 4) if m.recall is not None else "",
                    "f1": round(m.f1, 4) if m.f1 is not None else "",
                    "kappa": round(m.kappa, 4) if m.kappa is not None else "",
                    "precision_ci_low": round(s.precision_ci.low, 4) if s.precision_ci else "",
                    "precision_ci_high": round(s.precision_ci.high, 4) if s.precision_ci else "",
                    "recall_ci_low": round(s.recall_ci.low, 4) if s.recall_ci else "",
                    "recall_ci_high": round(s.recall_ci.high, 4) if s.recall_ci else "",
                    "f1_ci_low": round(s.f1_ci.low, 4) if s.f1_ci else "",
                    "f1_ci_high": round(s.f1_ci.high, 4) if s.f1_ci else "",
                    "note": s.note,
                }
            )
            writer.writerow(row)
