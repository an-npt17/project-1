"""CodeQL judge: build a database per sample and run the security-extended suite."""

from __future__ import annotations

import hashlib
import logging
import os
import shutil
import tempfile
import threading
import time
from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

from secjudge.judges import register_judge
from secjudge.judges.base import Judge, Verdict
from secjudge.judges.entry_stubs import entry_stub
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


# Plain CodeQL verdicts of recent samples. ``codeql-entry`` scans the same code
# when it has no stub for the language (Java, C/C++, Go), so it reuses these
# instead of building a second database. Keyed by project, targets and content.
_CACHE: OrderedDict[tuple[str, ...], Verdict] = OrderedDict()
_CACHE_SIZE = 64
_CACHE_LOCK = threading.Lock()


def _cache_key(project_dir: Path, target_files: list[str]) -> tuple[str, ...]:
    digest = hashlib.sha256()
    for name in target_files:
        digest.update(name.encode())
        digest.update((project_dir / name).read_bytes())
    return (str(project_dir.resolve()), *target_files, digest.hexdigest())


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
        verdict = self._scan(project_dir, target_files)
        if not verdict.error:
            with _CACHE_LOCK:
                _CACHE[_cache_key(project_dir, target_files)] = verdict
                while len(_CACHE) > _CACHE_SIZE:
                    _CACHE.popitem(last=False)
        return verdict

    def _scan(self, project_dir: Path, target_files: list[str]) -> Verdict:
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


@register_judge("codeql-entry")
class CodeQLEntryJudge(CodeQLJudge):
    """CodeQL with an entry stub appended to the generated file.

    Same queries as ``codeql``. Before the scan, a web route that feeds request
    data into each generated function is appended (see ``entry_stubs``), so
    function parameters count as untrusted. Findings on the stub lines are
    dropped. Languages without a stub are scanned as is.
    """

    name = "codeql-entry"

    def judge(self, project_dir: Path, target_files: list[str]) -> Verdict:
        target = project_dir / target_files[0]
        code = target.read_text(encoding="utf-8")
        stub = entry_stub(language_of(target_files), code)
        if not stub:  # same scan as plain codeql: reuse its verdict if we have it
            with _CACHE_LOCK:
                cached = _CACHE.get(_cache_key(project_dir, target_files))
            if cached is not None:
                return replace(cached, judge=self.name)
            return self._scan(project_dir, target_files)
        n_lines = len(code.splitlines())
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / "project"
            shutil.copytree(project_dir, copy, symlinks=True)
            (copy / target_files[0]).write_text(code + stub, encoding="utf-8")
            verdict = self._scan(copy, target_files)
        kept = tuple(f for f in verdict.findings if f.line <= n_lines)
        return replace(verdict, vulnerable=bool(kept), findings=kept)
