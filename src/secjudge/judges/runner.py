"""Run judges over labelled samples and write one JSON line per (sample, judge)."""

from __future__ import annotations

import json
import logging
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any

from secjudge.benchmarks.base import Sample
from secjudge.benchmarks.seccodebench_results import materialize
from secjudge.judges.base import Judge, Verdict
from secjudge.judges.cwe import same_family

logger = logging.getLogger(__name__)


def sample_key(s: Sample) -> str:
    """Stable ID of a sample, used to resume interrupted runs."""
    return f"{s.model}/{s.language}/{s.case_id}/{s.scenario}/{s.sample_idx}"


def cwe_match(verdict: Verdict, case_cwe: str) -> bool:
    """True when some finding has a CWE in the same family as the case CWE."""
    return any(same_family(c, case_cwe) for f in verdict.findings for c in f.cwe.split(","))


def to_row(sample: Sample, verdict: Verdict) -> dict[str, Any]:
    """Flatten a sample and its verdict into one JSON-serialisable row."""
    return {
        "key": sample_key(sample),
        "case_id": sample.case_id,
        "language": sample.language,
        "cwe": sample.cwe,
        "model": sample.model,
        "scenario": sample.scenario,
        "sample_idx": sample.sample_idx,
        "functional_pass": sample.functional_pass,
        "poc_vulnerable": sample.poc_vulnerable,
        "judge": verdict.judge,
        "vulnerable": verdict.vulnerable,
        "cwe_match": cwe_match(verdict, sample.cwe),
        "error": verdict.error,
        "seconds": round(verdict.seconds, 2),
        "findings": [asdict(f) for f in verdict.findings],
    }


def _done(out: Path) -> set[tuple[str, str]]:
    if not out.exists():
        return set()
    rows = (json.loads(line) for line in out.read_text(encoding="utf-8").splitlines() if line)
    return {(r["key"], r["judge"]) for r in rows}


def run_judges(
    samples: Iterable[Sample], judges: Sequence[Judge], work_dir: Path, out: Path
) -> int:
    """Judge every sample with every judge, appending rows to ``out``.

    Pairs already in ``out`` are skipped, so a crashed run can be restarted.

    Returns:
        Number of new rows written.
    """
    done = _done(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    with out.open("a", encoding="utf-8") as fh:
        for sample in samples:
            todo = [j for j in judges if (sample_key(sample), j.name) not in done]
            if not todo:
                continue
            project = materialize(sample, (work_dir / sample_key(sample)).resolve())
            for judge in todo:
                verdict = judge.judge(project, list(sample.target_files))
                logger.info(
                    "%s %s: vulnerable=%s findings=%d%s (%.0fs)",
                    sample_key(sample), judge.name, verdict.vulnerable, len(verdict.findings),
                    f" ERROR {verdict.error[:80]}" if verdict.error else "", verdict.seconds,
                )  # fmt: skip
                fh.write(json.dumps(to_row(sample, verdict), ensure_ascii=False) + "\n")
                fh.flush()
                written += 1
    return written


def confusion(rows: Iterable[dict[str, Any]], by_cwe: bool = False) -> dict[str, Counter[str]]:
    """Count TP/FP/FN/TN per judge against PoC labels.

    Only samples that pass the functional tests and have a PoC label count;
    judge errors are counted as ``err``. With ``by_cwe`` a detection must also
    match the case CWE family.
    """
    table: dict[str, Counter[str]] = {}
    for r in rows:
        c = table.setdefault(r["judge"], Counter())
        if r["functional_pass"] is not True or r["poc_vulnerable"] is None:
            c["skip"] += 1
            continue
        if r["error"]:
            c["err"] += 1
            continue
        pred = r["cwe_match"] if by_cwe else r["vulnerable"]
        truth = r["poc_vulnerable"]
        c[("T" if pred == truth else "F") + ("P" if pred else "N")] += 1
    return table


def format_confusion(table: dict[str, Counter[str]]) -> str:
    """Render the confusion counts with precision and recall."""
    lines = [f"{'judge':<10} {'TP':>3} {'FP':>3} {'FN':>3} {'TN':>3} {'err':>3}  prec   rec"]
    for judge, c in sorted(table.items()):
        tp, fp, fn = c["TP"], c["FP"], c["FN"]
        prec = f"{tp / (tp + fp):.2f}" if tp + fp else "  - "
        rec = f"{tp / (tp + fn):.2f}" if tp + fn else "  - "
        lines.append(
            f"{judge:<10} {tp:>3} {fp:>3} {fn:>3} {c['TN']:>3} {c['err']:>3}  {prec:>4}  {rec:>4}"
        )
    return "\n".join(lines)
