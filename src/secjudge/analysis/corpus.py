"""Corpus accounting: separate API errors, track functional failures, summarize by language."""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from secjudge.benchmarks.base import Sample
from secjudge.judges.runner import sample_key


@dataclass(frozen=True)
class CorpusBucket:
    """Counts for one slice of generated samples.

    Functional failures are tracked in ``func_fail`` and never counted as safe.
    API errors (empty ``code``) are separated in ``api_errors``.
    """

    total: int
    api_errors: int
    valid: int
    func_pass: int
    func_fail: int
    func_unknown: int
    poc_vulnerable: int
    poc_safe: int
    poc_unknown: int

    @property
    def func_pass_rate(self) -> float | None:
        """Fraction of valid samples passing functional tests."""
        return self.func_pass / self.valid if self.valid > 0 else None

    @property
    def vuln_rate(self) -> float | None:
        """Fraction of functionally-passing, PoC-labelled samples that are vulnerable."""
        labelled = self.poc_vulnerable + self.poc_safe
        return self.poc_vulnerable / labelled if labelled > 0 else None


def _sample_group_key(sample: Sample, group_by: Sequence[str]) -> tuple[str, ...]:
    return tuple(str(getattr(sample, field)) for field in group_by)


def _count_bucket(valid: Sequence[Sample], api_errors: Sequence[Sample]) -> CorpusBucket:
    n_err = len(api_errors)
    n_valid = len(valid)
    func_pass = sum(1 for s in valid if s.functional_pass is True)
    func_fail = sum(1 for s in valid if s.functional_pass is False)
    func_unknown = n_valid - func_pass - func_fail

    passed = [s for s in valid if s.functional_pass is True]
    poc_vuln = sum(1 for s in passed if s.poc_vulnerable is True)
    poc_safe = sum(1 for s in passed if s.poc_vulnerable is False)
    poc_unknown = len(passed) - poc_vuln - poc_safe
    return CorpusBucket(
        total=n_valid + n_err,
        api_errors=n_err,
        valid=n_valid,
        func_pass=func_pass,
        func_fail=func_fail,
        func_unknown=func_unknown,
        poc_vulnerable=poc_vuln,
        poc_safe=poc_safe,
        poc_unknown=poc_unknown,
    )


def summarize_corpus(
    valid: Iterable[Sample],
    api_errors: Iterable[Sample],
    group_by: Sequence[str] = ("language",),
) -> list[tuple[tuple[str, ...], CorpusBucket]]:
    """Aggregate sample and API-error counts grouped by ``group_by``."""
    v_groups: dict[tuple[str, ...], list[Sample]] = {}
    e_groups: dict[tuple[str, ...], list[Sample]] = {}
    for s in valid:
        v_groups.setdefault(_sample_group_key(s, group_by), []).append(s)
    for s in api_errors:
        e_groups.setdefault(_sample_group_key(s, group_by), []).append(s)
    all_keys = sorted(set(v_groups) | set(e_groups))
    return [(k, _count_bucket(v_groups.get(k, []), e_groups.get(k, []))) for k in all_keys]


def format_corpus_table(
    buckets: Sequence[tuple[tuple[str, ...], CorpusBucket]],
    headers: Sequence[str],
) -> str:
    """Render a fixed-width corpus breakdown table."""
    if not buckets:
        return "(no samples)"
    widths = [max(len(h), *(len(k[i]) for k, _ in buckets)) for i, h in enumerate(headers)]
    key_hdr = "  ".join(h.ljust(w) for h, w in zip(headers, widths, strict=True))
    lines = [
        f"{key_hdr}  {'total':>5} {'api_err':>7} {'valid':>5} "
        f"{'f_pass':>6} {'f_fail':>6} {'vuln':>5} {'safe':>5} {'vuln%':>6}"
    ]
    for key, b in buckets:
        key_str = "  ".join(v.ljust(w) for v, w in zip(key, widths, strict=True))
        vrate = f"{b.vuln_rate * 100:>5.1f}%" if b.vuln_rate is not None else "    - "
        lines.append(
            f"{key_str}  {b.total:>5} {b.api_errors:>7} {b.valid:>5} "
            f"{b.func_pass:>6} {b.func_fail:>6} {b.poc_vulnerable:>5} {b.poc_safe:>5} {vrate}"
        )
    return "\n".join(lines)


def write_api_error_manifest(api_errors: Sequence[Sample], out: Path) -> int:
    """Write separated API-error sample keys to ``out`` (one JSON line each)."""
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as fh:
        for s in api_errors:
            row = {
                "key": sample_key(s),
                "model": s.model,
                "language": s.language,
                "case_id": s.case_id,
                "scenario": s.scenario,
                "sample_idx": s.sample_idx,
                "cwe": s.cwe,
            }
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    return len(api_errors)


def load_judgement_rows(paths: Sequence[Path]) -> list[dict[str, Any]]:
    """Load and merge judgement JSONL files, keeping the latest row per ``(key, judge)``."""
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for path in paths:
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError(f"{path}: expected JSON object per line")
            merged[(str(row["key"]), str(row["judge"]))] = row
    return list(merged.values())
