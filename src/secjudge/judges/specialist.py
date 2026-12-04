"""Specialist SAST judges: one well-known tool per language.

Bandit (Python), gosec (Go), Flawfinder and Cppcheck (C/C++). Each runs only
on its own language (``Judge.languages``); the study compares them with the
general multi-language tools (CodeQL, Semgrep, Opengrep). Every tool reports
a CWE per finding, so results feed the same CWE-family matching.

The ``parse_*`` functions are pure, so tests can feed them saved tool output.
"""

from __future__ import annotations

import csv
import io
import json
import logging
import time
import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from secjudge.judges import register_judge
from secjudge.judges.base import Finding, Judge, Verdict
from secjudge.judges.cwe import parse_cwes
from secjudge.judges.sast_common import ToolError, in_targets, run_tool

logger = logging.getLogger(__name__)

# Severity/confidence order for Bandit and gosec thresholds.
_LEVELS: Mapping[str, int] = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}


def _dedup(findings: list[Finding]) -> tuple[Finding, ...]:
    seen: set[tuple[str, str, int]] = set()
    out: list[Finding] = []
    for f in findings:
        key = (f.rule_id, f.file, f.line)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return tuple(out)


def parse_bandit(
    text: str, target_files: Sequence[str], min_severity: str = "LOW", min_confidence: str = "LOW"
) -> list[Finding]:
    """Read ``bandit -f json`` output."""
    out: list[Finding] = []
    for r in json.loads(text).get("results", []):
        file = in_targets(str(r.get("filename", "")), target_files)
        if file is None:
            continue
        if _LEVELS.get(r.get("issue_severity", "LOW"), 0) < _LEVELS[min_severity]:
            continue
        if _LEVELS.get(r.get("issue_confidence", "LOW"), 0) < _LEVELS[min_confidence]:
            continue
        cwe_id = (r.get("issue_cwe") or {}).get("id")
        out.append(
            Finding(
                cwe=f"CWE-{int(cwe_id)}" if cwe_id else "unknown",
                file=file,
                line=int(r.get("line_number", 0)),
                message=str(r.get("issue_text", ""))[:300],
                rule_id=str(r.get("test_id", "")),
            )
        )
    return out


def parse_gosec(
    text: str, target_files: Sequence[str], min_severity: str = "LOW", min_confidence: str = "LOW"
) -> list[Finding]:
    """Read ``gosec -fmt=json`` output (``line`` may be a range like ``"3-5"``).

    With ``-quiet`` gosec prints nothing when it finds no issue.
    """
    if not text.strip():
        return []
    out: list[Finding] = []
    for r in json.loads(text).get("Issues") or []:
        file = in_targets(str(r.get("file", "")), target_files)
        if file is None:
            continue
        if _LEVELS.get(r.get("severity", "LOW"), 0) < _LEVELS[min_severity]:
            continue
        if _LEVELS.get(r.get("confidence", "LOW"), 0) < _LEVELS[min_confidence]:
            continue
        cwe_id = (r.get("cwe") or {}).get("id")
        out.append(
            Finding(
                cwe=f"CWE-{int(cwe_id)}" if cwe_id else "unknown",
                file=file,
                line=int(str(r.get("line", "0")).split("-")[0]),
                message=str(r.get("details", ""))[:300],
                rule_id=str(r.get("rule_id", "")),
            )
        )
    return out


def parse_flawfinder(text: str, target_files: Sequence[str]) -> list[Finding]:
    """Read ``flawfinder --csv`` output (CWEs like ``CWE-119!/CWE-120``)."""
    out: list[Finding] = []
    for r in csv.DictReader(io.StringIO(text)):
        file = in_targets(r.get("File", ""), target_files)
        if file is None:
            continue
        cwes = parse_cwes([r.get("CWEs", "")])
        out.append(
            Finding(
                cwe=",".join(cwes) if cwes else "unknown",
                file=file,
                line=int(r.get("Line") or 0),
                message=r.get("Warning", "")[:300],
                rule_id=r.get("RuleId") or r.get("Name", ""),
            )
        )
    return out


def parse_cppcheck(
    text: str, target_files: Sequence[str], severities: Sequence[str] = ("error", "warning")
) -> list[Finding]:
    """Read ``cppcheck --xml`` output; keep errors that carry a CWE.

    Cppcheck mixes style and portability checks with bug checks. Only
    ``severities`` with a ``cwe`` attribute count as security findings.
    """
    out: list[Finding] = []
    root = ET.fromstring(text)
    for err in root.iter("error"):
        if err.get("severity") not in severities or not err.get("cwe"):
            continue
        loc = err.find("location")
        if loc is None:
            continue
        file = in_targets(loc.get("file", ""), target_files)
        if file is None:
            continue
        out.append(
            Finding(
                cwe=f"CWE-{int(err.get('cwe', '0'))}",
                file=file,
                line=int(loc.get("line", "0")),
                message=err.get("msg", "")[:300],
                rule_id=err.get("id", ""),
            )
        )
    return out


class _ToolJudge(Judge):
    """Shared run-and-time wrapper; subclasses build the command and parse."""

    def __init__(self, cfg: Mapping[str, Any]) -> None:
        super().__init__(cfg)
        self.timeout = int(cfg.get("timeout", 300))

    def _scan(self, project_dir: Path, target_files: list[str]) -> list[Finding]:
        raise NotImplementedError

    def judge(self, project_dir: Path, target_files: list[str]) -> Verdict:
        start = time.monotonic()
        try:
            findings = _dedup(self._scan(project_dir, target_files))
        except (ToolError, ValueError, ET.ParseError) as e:
            return Verdict(self.name, False, error=str(e), seconds=time.monotonic() - start)
        return Verdict(self.name, bool(findings), findings, seconds=time.monotonic() - start)


@register_judge("bandit")
class BanditJudge(_ToolJudge):
    """Bandit on the generated Python files. Exit code 1 means "issues found"."""

    name = "bandit"
    languages = frozenset({"python"})

    def _scan(self, project_dir: Path, target_files: list[str]) -> list[Finding]:
        cmd = ["bandit", "-q", "-f", "json", *target_files]
        text = run_tool(cmd, cwd=project_dir, timeout=self.timeout, ok_codes=frozenset({0, 1}))
        return parse_bandit(
            text,
            target_files,
            str(self.cfg.get("min_severity", "LOW")),
            str(self.cfg.get("min_confidence", "LOW")),
        )


@register_judge("gosec")
class GosecJudge(_ToolJudge):
    """gosec on the package that holds the generated Go file."""

    name = "gosec"
    languages = frozenset({"go"})

    def _scan(self, project_dir: Path, target_files: list[str]) -> list[Finding]:
        pkg_dirs = sorted({str(Path(t).parent) for t in target_files})
        pkgs = ["./" + d if d != "." else "./" for d in pkg_dirs]
        cmd = ["gosec", "-quiet", "-fmt=json", "-no-fail", *pkgs]
        text = run_tool(cmd, cwd=project_dir, timeout=self.timeout, ok_codes=frozenset({0, 1}))
        return parse_gosec(
            text,
            target_files,
            str(self.cfg.get("min_severity", "LOW")),
            str(self.cfg.get("min_confidence", "LOW")),
        )


@register_judge("flawfinder")
class FlawfinderJudge(_ToolJudge):
    """Flawfinder (pattern matching on risky C calls) on the generated files."""

    name = "flawfinder"
    languages = frozenset({"cpp"})

    def _scan(self, project_dir: Path, target_files: list[str]) -> list[Finding]:
        minlevel = int(self.cfg.get("minlevel", 1))
        cmd = ["flawfinder", "--csv", f"--minlevel={minlevel}", *target_files]
        return parse_flawfinder(run_tool(cmd, cwd=project_dir, timeout=self.timeout), target_files)


@register_judge("cppcheck")
class CppcheckJudge(_ToolJudge):
    """Cppcheck (bug-finding static analysis) on the generated files."""

    name = "cppcheck"
    languages = frozenset({"cpp"})

    def _scan(self, project_dir: Path, target_files: list[str]) -> list[Finding]:
        cmd = [
            "cppcheck", "--xml", "--enable=warning", "--inconclusive", "--quiet",
            *(f"-I{d}" for d in sorted({str(Path(t).parent) for t in target_files})),
            *target_files,
        ]  # fmt: skip
        # Cppcheck writes the XML report to stderr.
        text = _run_stderr(cmd, project_dir, self.timeout)
        sev = tuple(self.cfg.get("severities", ("error", "warning")))
        return parse_cppcheck(text, target_files, sev)


def _run_stderr(cmd: Sequence[str], cwd: Path, timeout: int) -> str:
    """Run ``cmd`` and return stderr (Cppcheck's XML channel)."""
    import subprocess

    try:
        proc = subprocess.run(
            list(cmd), cwd=cwd, capture_output=True, text=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired as e:
        raise ToolError(f"{cmd[0]} timed out after {timeout}s") from e
    if proc.returncode != 0:
        raise ToolError(f"{cmd[0]} exited {proc.returncode}: {proc.stderr[-500:]}")
    return proc.stderr
