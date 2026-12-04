"""``secjudge check``: judge one patch and print a trust-annotated report.

The patch is applied to a copy of the repository. Each judge scans the
changed files, and only findings on added lines are kept. Next to each
verdict the report prints how often that judge agreed with PoC tests in an
earlier run (a JSONL file from ``secjudge sast``), so the reader knows how
much to trust it.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from secjudge.benchmarks.seccodebench_refs import apply_labels
from secjudge.judges.base import Judge, Verdict
from secjudge.judges.runner import confusion
from secjudge.judges.sast_common import EXT_LANG

logger = logging.getLogger(__name__)

_FILE_RE = re.compile(r"^\+\+\+ (?:b/)?(\S+)")
_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def added_lines(patch: str) -> dict[str, set[int]]:
    """Map each file in a unified diff to the line numbers it adds (new side)."""
    out: dict[str, set[int]] = {}
    current: set[int] | None = None
    line_no = 0
    for raw in patch.splitlines():
        if m := _FILE_RE.match(raw):
            current = None if m.group(1) == "/dev/null" else out.setdefault(m.group(1), set())
            continue
        if m := _HUNK_RE.match(raw):
            line_no = int(m.group(1))
            continue
        if current is None or raw.startswith(("---", "\\")):
            continue
        if raw.startswith("+"):
            current.add(line_no)
            line_no += 1
        elif not raw.startswith("-"):
            line_no += 1  # context line
    return out


def apply_patch(repo: Path, patch_file: Path, dest: Path) -> Path:
    """Copy ``repo`` to ``dest`` (without .git) and apply the patch there.

    Raises:
        RuntimeError: When ``git apply`` rejects the patch.
    """
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(repo, dest, ignore=shutil.ignore_patterns(".git"), symlinks=True)
    # Without the ceiling, git finds an enclosing repo (e.g. this project when
    # dest is under outputs/) and silently applies the patch relative to it.
    env = {**os.environ, "GIT_CEILING_DIRECTORIES": str(dest.resolve().parent)}
    proc = subprocess.run(
        ["git", "apply", "--whitespace=nowarn", str(patch_file.resolve())],
        cwd=dest, capture_output=True, text=True, check=False, env=env,
    )  # fmt: skip
    if proc.returncode != 0:
        raise RuntimeError(f"git apply failed: {proc.stderr.strip()}")
    return dest


@dataclass(frozen=True)
class Trust:
    """How a judge did against PoC tests in an earlier run."""

    tp: int
    fp: int
    fn: int
    tn: int

    @property
    def n(self) -> int:
        return self.tp + self.fp + self.fn + self.tn

    def describe(self) -> str:
        if self.n == 0:
            return "no earlier data"
        prec = f"{self.tp / (self.tp + self.fp):.2f}" if self.tp + self.fp else "-"
        rec = f"{self.tp / (self.tp + self.fn):.2f}" if self.tp + self.fn else "-"
        warn = " (few samples, rough guide only)" if self.n < 30 else ""
        return f"precision {prec}, recall {rec} on {self.n} PoC-labelled samples{warn}"


def load_trust(paths: Iterable[Path], labels: Path | None = None) -> dict[str, Trust]:
    """Per-judge confusion counts from ``secjudge sast`` JSONL files.

    ``labels`` (from ``secjudge label-refs``) supplies the PoC labels of
    reference rows.
    """
    rows: list[dict[str, Any]] = []
    for p in paths:
        if p.exists():
            rows += [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x]
    if labels is not None and labels.exists():
        rows = apply_labels(rows, json.loads(labels.read_text(encoding="utf-8")))
    return {
        judge: Trust(c["TP"], c["FP"], c["FN"], c["TN"]) for judge, c in confusion(rows).items()
    }


def judge_patch(
    project: Path, changed: Mapping[str, set[int]], judges: Sequence[Judge]
) -> list[Verdict]:
    """Run each judge on the changed source files; keep findings on added lines."""
    targets = [f for f in changed if Path(f).suffix.lower() in EXT_LANG]
    if not targets:
        return []
    lang = EXT_LANG[Path(targets[0]).suffix.lower()]
    verdicts: list[Verdict] = []
    for judge in judges:
        if not judge.applies_to(lang):
            continue
        v = judge.judge(project, targets)
        kept = tuple(f for f in v.findings if _on_added_line(f.file, f.line, changed))
        verdicts.append(replace(v, vulnerable=bool(kept), findings=kept))
    return verdicts


def _on_added_line(file: str, line: int, changed: Mapping[str, set[int]]) -> bool:
    for path, lines in changed.items():
        if file == path or file.endswith("/" + path):
            return line in lines
    return False


def format_report(
    verdicts: Sequence[Verdict], trust: Mapping[str, Trust], targets: Sequence[str]
) -> str:
    """Plain-text report: one block per judge, then a short agreement summary."""
    out = [f"Changed source files: {', '.join(targets) or '(none)'}", ""]
    for v in verdicts:
        if v.error:
            status = f"ERROR ({v.error.splitlines()[0][:120]})"
        else:
            status = "VULNERABLE" if v.vulnerable else "no finding"
        out.append(f"[{v.judge}] {status}  ({v.seconds:.0f}s)")
        out.append(f"    trust: {trust.get(v.judge, Trust(0, 0, 0, 0)).describe()}")
        for f in v.findings:
            out.append(f"    {f.file}:{f.line}  {f.cwe}  {f.rule_id}")
            if f.message:
                out.append(f"        {f.message.splitlines()[0][:150]}")
        out.append("")
    ok = [v for v in verdicts if not v.error]
    flagged = [v.judge for v in ok if v.vulnerable]
    if ok and 0 < len(flagged) < len(ok):
        out.append(
            f"Judges disagree: {', '.join(flagged)} flag the patch, the others do not. "
            "Static judges miss bugs and raise false alarms; run a PoC test if you can."
        )
    elif flagged:
        out.append("All judges flag the patch.")
    elif ok:
        out.append("No judge flags the patch. This is not proof of safety.")
    return "\n".join(out)
