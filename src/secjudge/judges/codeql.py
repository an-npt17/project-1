"""CodeQL judge: build a database per sample and run the security-extended suite."""

from __future__ import annotations

import logging
import os
import tempfile
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from secjudge.judges import register_judge
from secjudge.judges.base import Judge, Verdict
from secjudge.judges.sarif import parse_sarif
from secjudge.judges.sast_common import ToolError, language_of, run_tool

logger = logging.getLogger(__name__)

# SecCodeBench language -> (CodeQL language, build mode).
# Maven is not installed and the scaffolds pull many jars, so Java and C/C++
# use build-mode none (source-only extraction). Go has no "none" mode.
CODEQL_LANG: Mapping[str, tuple[str, str]] = {
    "cpp": ("cpp", "none"),
    "go": ("go", "autobuild"),
    "java": ("java", "none"),
    "nodejs": ("javascript", "none"),
    "python": ("python", "none"),
}


@register_judge("codeql")
class CodeQLJudge(Judge):
    """Run CodeQL on the whole project, keep findings in the generated files.

    Args:
        cfg: ``packs`` (CodeQL language -> pinned query pack), ``suite``
            (format string with ``{lang}``), ``threads``, ``ram_mb``, ``timeout``.
    """

    name = "codeql"

    def __init__(self, cfg: Mapping[str, Any]) -> None:
        super().__init__(cfg)
        self.packs = {str(k): str(v) for k, v in cfg["packs"].items()}
        self.suite = str(cfg.get("suite", "codeql-suites/{lang}-security-extended.qls"))
        self.threads = int(cfg.get("threads", 0))
        self.ram_mb = int(cfg.get("ram_mb", 4096))
        self.timeout = int(cfg.get("timeout", 1800))

    def _env(self) -> dict[str, str]:
        env = dict(os.environ)
        # Go autobuild: never download a newer toolchain mid-study.
        env.setdefault("GOTOOLCHAIN", "local")
        return env

    def judge(self, project_dir: Path, target_files: list[str]) -> Verdict:
        start = time.monotonic()
        lang, build_mode = CODEQL_LANG[language_of(target_files)]
        common = [f"--threads={self.threads}", f"--ram={self.ram_mb}"]
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "db"
            sarif = Path(tmp) / "codeql.sarif"
            create = [
                "codeql", "database", "create", str(db), f"--language={lang}",
                f"--source-root={project_dir}", f"--build-mode={build_mode}",
                "--overwrite", "--quiet", *common,
            ]  # fmt: skip
            try:
                run_tool(create, cwd=project_dir, timeout=self.timeout, env=self._env())
            except ToolError as e:
                # Build failures are their own outcome in the study (proposal §4).
                return Verdict(
                    self.name, False, error=f"build: {e}", seconds=time.monotonic() - start
                )
            query = f"{self.packs[lang]}:{self.suite.format(lang=lang)}"
            analyze = [
                "codeql", "database", "analyze", str(db), query,
                "--format=sarif-latest", f"--output={sarif}", "--quiet", *common,
            ]  # fmt: skip
            try:
                run_tool(analyze, cwd=project_dir, timeout=self.timeout)
            except ToolError as e:
                return Verdict(
                    self.name, False, error=f"analyze: {e}", seconds=time.monotonic() - start
                )
            findings = parse_sarif(sarif, target_files)
        return Verdict(self.name, bool(findings), tuple(findings), seconds=time.monotonic() - start)
