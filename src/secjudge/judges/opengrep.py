"""Opengrep judges: the open-source Semgrep fork with its own rule set.

``opengrep`` runs the pinned ``opengrep-rules`` security rules one file at a
time, like Semgrep CE. ``opengrep-taint`` adds ``--taint-intrafile``, which
follows tainted data across functions inside one file. Semgrep CE dropped
that, so the pair measures what cross-function taint adds.
"""

from __future__ import annotations

import logging
import tempfile
import time
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

from secjudge.judges import register_judge
from secjudge.judges.base import Judge, Verdict
from secjudge.judges.sarif import parse_sarif
from secjudge.judges.sast_common import ToolError, language_of, run_tool

logger = logging.getLogger(__name__)

# Benchmark language -> sub-folder of opengrep-rules.
RULE_DIRS: Mapping[str, str] = {
    "cpp": "c",
    "go": "go",
    "java": "java",
    "nodejs": "javascript",
    "python": "python",
}


@register_judge("opengrep")
class OpengrepJudge(Judge):
    """Run Opengrep with the language's security rules on the generated files.

    Args:
        cfg: ``binary``, ``rules_dir`` (opengrep-rules checkout), ``timeout``
            and ``security_only`` (keep only rules tagged ``security``).
    """

    name = "opengrep"
    extra_args: tuple[str, ...] = ()

    def __init__(self, cfg: Mapping[str, Any]) -> None:
        super().__init__(cfg)
        self.binary = str(Path(str(cfg["binary"])).resolve())
        self.rules_dir = Path(str(cfg["rules_dir"])).resolve()
        self.timeout = int(cfg.get("timeout", 600))
        self.security_only = bool(cfg.get("security_only", True))

    def _short_rule(self, rule_id: str) -> str:
        """Drop the dotted checkout path Opengrep puts in front of rule IDs."""
        marker = "opengrep-rules."
        return rule_id.split(marker, 1)[1] if marker in rule_id else rule_id

    def judge(self, project_dir: Path, target_files: list[str]) -> Verdict:
        start = time.monotonic()
        rules = self.rules_dir / RULE_DIRS[language_of(target_files)]
        try:
            with tempfile.TemporaryDirectory() as tmp:
                sarif = Path(tmp) / "opengrep.sarif"
                cmd = [
                    self.binary, "scan", "--config", str(rules), "--sarif",
                    "-o", str(sarif), "--quiet", *self.extra_args, *target_files,
                ]  # fmt: skip
                run_tool(cmd, cwd=project_dir, timeout=self.timeout)
                tag = "security" if self.security_only else None
                findings = parse_sarif(sarif, target_files, require_tag=tag)
        except ToolError as e:
            return Verdict(self.name, False, error=str(e), seconds=time.monotonic() - start)
        findings = [replace(f, rule_id=self._short_rule(f.rule_id)) for f in findings]
        return Verdict(self.name, bool(findings), tuple(findings), seconds=time.monotonic() - start)


@register_judge("opengrep-taint")
class OpengrepTaintJudge(OpengrepJudge):
    """``opengrep`` plus intra-file, cross-function taint analysis."""

    name = "opengrep-taint"
    extra_args = ("--taint-intrafile",)
