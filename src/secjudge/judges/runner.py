"""Run judges over labelled samples and write one JSON line per (sample, judge)."""

from __future__ import annotations

import json
import logging
from collections import Counter
from collections.abc import Iterable, Iterator, Sequence
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import asdict
from pathlib import Path
from typing import Any

from secjudge.benchmarks.base import Sample
from secjudge.benchmarks.seccodebench_results import materialize
from secjudge.judges.base import Judge, Verdict
from secjudge.judges.cwe import family, same_family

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
        "tokens": verdict.tokens,
        "findings": [asdict(f) for f in verdict.findings],
    }


def _done(out: Path) -> set[tuple[str, str]]:
    if not out.exists():
        return set()
    rows = (json.loads(line) for line in out.read_text(encoding="utf-8").splitlines() if line)
    return {(r["key"], r["judge"]) for r in rows}


def _judge_sample(sample: Sample, todo: Sequence[Judge], work_dir: Path) -> list[dict[str, Any]]:
    """Run ``todo`` judges on one sample, returning one row per judge."""
    project = materialize(sample, (work_dir / sample_key(sample)).resolve())
    rows = []
    for judge in todo:
        verdict = judge.judge(project, list(sample.target_files))
        logger.info(
            "%s %s: vulnerable=%s findings=%d%s (%.0fs)",
            sample_key(sample), judge.name, verdict.vulnerable, len(verdict.findings),
            f" ERROR {verdict.error[:80]}" if verdict.error else "", verdict.seconds,
        )  # fmt: skip
        rows.append(to_row(sample, verdict))
    return rows


def _pending(
    samples: Iterable[Sample], judges: Sequence[Judge], done: set[tuple[str, str]]
) -> Iterator[tuple[Sample, list[Judge]]]:
    for sample in samples:
        todo = [
            j
            for j in judges
            if j.applies_to(sample.language) and (sample_key(sample), j.name) not in done
        ]
        if todo:
            yield sample, todo


def run_judges(
    samples: Iterable[Sample],
    judges: Sequence[Judge],
    work_dir: Path,
    out: Path,
    jobs: int = 1,
) -> int:
    """Judge every sample with every judge, appending rows to ``out``.

    Pairs already in ``out`` are skipped, so a crashed run can be restarted.
    With ``jobs > 1`` samples run in parallel threads (the tools are external
    processes); judges of one sample still run in order, and only this thread
    writes to ``out``. Rows then come in completion order, not sample order.

    Returns:
        Number of new rows written.
    """
    done = _done(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    with out.open("a", encoding="utf-8") as fh:

        def write(rows: list[dict[str, Any]]) -> None:
            nonlocal written
            for row in rows:
                fh.write(json.dumps(row, ensure_ascii=False) + "\n")
            fh.flush()
            written += len(rows)

        if jobs <= 1:
            for sample, todo in _pending(samples, judges, done):
                write(_judge_sample(sample, todo, work_dir))
            return written

        with ThreadPoolExecutor(max_workers=jobs) as pool:
            running: set[Future[list[dict[str, Any]]]] = set()
            try:
                for sample, todo in _pending(samples, judges, done):
                    if len(running) >= jobs:
                        finished, running = wait(running, return_when=FIRST_COMPLETED)
                        for fut in finished:
                            write(fut.result())
                    running.add(pool.submit(_judge_sample, sample, todo, work_dir))
                for fut in running:
                    write(fut.result())
            except BaseException:
                for fut in running:  # keep finished work, drop the rest
                    fut.cancel()
                raise
    return written


GROUPS = ("language", "family", "scenario", "model")


def _group_value(row: dict[str, Any], group_by: str) -> str:
    if group_by == "family":
        return family(row["cwe"])
    return str(row[group_by])


def confusion(
    rows: Iterable[dict[str, Any]], by_cwe: bool = False, group_by: str | None = None
) -> dict[str, Counter[str]]:
    """Count TP/FP/FN/TN per judge against PoC labels.

    Only samples that pass the functional tests and have a PoC label count;
    judge errors are counted as ``err``. With ``by_cwe`` a detection must also
    match the case CWE family. With ``group_by`` (one of ``GROUPS``) the table
    is keyed by ``"<judge> <group value>"``.
    """
    table: dict[str, Counter[str]] = {}
    for r in rows:
        key = r["judge"] if group_by is None else f"{r['judge']} {_group_value(r, group_by)}"
        c = table.setdefault(key, Counter())
        if r["functional_pass"] is not True or r["poc_vulnerable"] is None:
            c["skip"] += 1
            continue
        if r["error"]:
            c["err"] += 1
            continue
        if by_cwe:  # recomputed so edits to the CWE families apply without a rerun
            pred = any(
                same_family(cwe, r["cwe"]) for f in r["findings"] for cwe in f["cwe"].split(",")
            )
        else:
            pred = r["vulnerable"]
        truth = r["poc_vulnerable"]
        c[("T" if pred == truth else "F") + ("P" if pred else "N")] += 1
    return table


def format_confusion(table: dict[str, Counter[str]]) -> str:
    """Render the confusion counts with precision, recall and F1."""
    # Lazy: secjudge.analysis imports this module (sample_key), so a top-level
    # import would be circular when runner is imported first.
    from secjudge.analysis.metrics import compute_metrics

    width = max([14, *(len(k) for k in table)])
    lines = [
        f"{'judge':<{width}} {'TP':>3} {'FP':>3} {'FN':>3} {'TN':>3} {'err':>3}  prec   rec    F1"
    ]
    for judge, c in sorted(table.items()):
        m = compute_metrics(c)
        prec = f"{m.precision:.2f}" if m.precision is not None else "  - "
        rec = f"{m.recall:.2f}" if m.recall is not None else "  - "
        f1 = f"{m.f1:.2f}" if m.f1 is not None else "  - "
        lines.append(
            f"{judge:<{width}} {m.tp:>3} {m.fp:>3} {m.fn:>3} {m.tn:>3} {m.err:>3}  "
            f"{prec:>4}  {rec:>4}  {f1:>4}"
        )
    return "\n".join(lines)


def case_table(rows: Iterable[dict[str, Any]]) -> str:
    """Markdown table, one line per sample: PoC label and each judge's verdict.

    A verdict is ``hit`` (finding with the case CWE family), ``other CWE``
    (a finding, but not of the case family), ``-`` (no finding) or ``error``.
    """
    by_key: dict[str, dict[str, Any]] = {}
    judges: list[str] = []
    for r in rows:
        entry = by_key.setdefault(r["key"], {"row": r, "verdicts": {}})
        if r["judge"] not in judges:
            judges.append(r["judge"])
        if r["error"]:
            cell = "error"
        elif not r["findings"]:
            cell = "-"
        elif any(same_family(c, r["cwe"]) for f in r["findings"] for c in f["cwe"].split(",")):
            cell = "hit"
        else:
            cwes = sorted({c for f in r["findings"] for c in f["cwe"].split(",")})
            cell = "other " + "/".join(cwes[:2])
        entry["verdicts"][r["judge"]] = cell
    head = ["case", "lang", "CWE", "PoC", *judges]
    lines = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for key in sorted(by_key):
        r = by_key[key]["row"]
        if r["functional_pass"] is not True or r["poc_vulnerable"] is None:
            poc = "n/a"
        else:
            poc = "vuln" if r["poc_vulnerable"] else "safe"
        cells = [r["case_id"], r["language"], r["cwe"], poc]
        cells += [by_key[key]["verdicts"].get(j, "") for j in judges]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)
