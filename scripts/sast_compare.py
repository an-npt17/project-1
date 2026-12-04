"""Compare judges on `secjudge sast` JSONL outputs: general vs specialist SAST.

Usage:
    uv run python scripts/sast_compare.py outputs/sast/cweval_refs.jsonl [--labels F] [--md OUT]

Prints, per language and judge: TP/FP/FN/TN, precision, recall, F1 with a
CWE-family match ("finding with the case's CWE family"), plus two virtual
judges per language:

- ``ANY-general``: any of CodeQL / Semgrep / Opengrep flags the sample;
- ``ANY-specialist``: any specialist tool for that language flags it.

For CWEval (secure/insecure pairs) it also prints pair accuracy: the share of
tasks where the judge flags the insecure version and not the secure one.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from secjudge.judges.cwe import same_family

GENERAL = ("codeql", "semgrep", "opengrep")
SPECIALIST = {
    "python": ("bandit",),
    "go": ("gosec",),
    "cpp": ("flawfinder", "cppcheck"),
}
FORMAL = ("esbmc",)


def predict(row: dict[str, Any]) -> bool:
    """CWE-family match: some finding shares the case CWE family."""
    return any(same_family(c, row["cwe"]) for f in row["findings"] for c in f["cwe"].split(","))


def load(path: Path, labels: Path | None) -> list[dict[str, Any]]:
    rows = [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x]
    if labels and labels.exists():
        from secjudge.benchmarks.seccodebench_refs import apply_labels

        rows = apply_labels(rows, json.loads(labels.read_text(encoding="utf-8")))
    return [r for r in rows if r["functional_pass"] is True and r["poc_vulnerable"] is not None]


def add_virtual(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Add ANY-general / ANY-specialist rows (error rows count as no finding)."""
    by_key: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        by_key[r["key"]].append(r)
    out = list(rows)
    for rs in by_key.values():
        lang = rs[0]["language"]
        groups = {"ANY-general": GENERAL, "ANY-specialist": SPECIALIST.get(lang, ())}
        for name, members in groups.items():
            got = [r for r in rs if r["judge"] in members and not r["error"]]
            if not got:
                continue
            base = dict(got[0])
            base.update(judge=name, error=None, findings=[f for r in got for f in r["findings"]])
            out.append(base)
    return out


def table(rows: list[dict[str, Any]]) -> dict[tuple[str, str], Counter[str]]:
    t: dict[tuple[str, str], Counter[str]] = defaultdict(Counter)
    for r in rows:
        c = t[(r["language"], r["judge"])]
        if r["error"]:
            c["err"] += 1
            continue
        pred, truth = predict(r), bool(r["poc_vulnerable"])
        c[("T" if pred == truth else "F") + ("P" if pred else "N")] += 1
    return t


def pair_accuracy(rows: list[dict[str, Any]]) -> dict[tuple[str, str], tuple[int, int]]:
    """CWEval only: (pairs right, pairs scored) per (language, judge)."""
    pairs: dict[tuple[str, str, str], dict[bool, bool]] = defaultdict(dict)
    for r in rows:
        if r["error"] or "/secure/" not in r["key"] and "/insecure/" not in r["key"]:
            continue
        task = r["key"].rsplit("/", 2)[0]
        pairs[(r["language"], r["judge"], task)][bool(r["poc_vulnerable"])] = predict(r)
    out: dict[tuple[str, str], list[int]] = defaultdict(lambda: [0, 0])
    for (lang, judge, _), p in pairs.items():
        if len(p) < 2:
            continue
        out[(lang, judge)][1] += 1
        out[(lang, judge)][0] += int(p[True] and not p[False])
    return {k: (v[0], v[1]) for k, v in out.items()}


def fmt(x: float | None) -> str:
    return "-" if x is None else f"{x:.2f}"


def render(rows: list[dict[str, Any]], title: str) -> str:
    rows = add_virtual(rows)
    t, pa = table(rows), pair_accuracy(rows)
    lines = [
        f"### {title}",
        "",
        "| lang | judge | kind | TP | FP | FN | TN | err | prec | rec | F1 | pair acc |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for (lang, judge), c in sorted(t.items()):
        tp, fp, fn = c["TP"], c["FP"], c["FN"]
        p = tp / (tp + fp) if tp + fp else None
        rc = tp / (tp + fn) if tp + fn else None
        f1 = 2 * p * rc / (p + rc) if p and rc else None
        kind = (
            "formal" if judge in FORMAL
            else "union" if judge.startswith("ANY-")
            else "specialist" if any(judge in v for v in SPECIALIST.values())
            else "llm" if judge.startswith("llm")
            else "general"
        )  # fmt: skip
        right, n = pa.get((lang, judge), (0, 0))
        pa_s = f"{right}/{n} ({right / n:.2f})" if n else "-"
        lines.append(
            f"| {lang} | {judge} | {kind} | {tp} | {fp} | {fn} | {c['TN']} | {c['err']} "
            f"| {fmt(p)} | {fmt(rc)} | {fmt(f1)} | {pa_s} |"
        )
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("jsonl", nargs="+")
    ap.add_argument("--labels", default="outputs/sast/reference_labels.json")
    ap.add_argument("--md", default="", help="also write the tables to this file")
    args = ap.parse_args()
    parts = [render(load(Path(p), Path(args.labels)), Path(p).name) for p in args.jsonl]
    text = "\n".join(parts)
    sys.stdout.write(text)
    if args.md:
        Path(args.md).write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
