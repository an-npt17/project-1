"""Semgrep judge: community security rulesets, frozen to a local cache."""

from __future__ import annotations

import hashlib
import logging
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

from secjudge.judges import register_judge
from secjudge.judges.base import Judge, Verdict
from secjudge.judges.sarif import parse_sarif
from secjudge.judges.sast_common import ToolError, run_tool

logger = logging.getLogger(__name__)

REGISTRY_URL = "https://semgrep.dev/c/{ruleset}"


def fetch_ruleset(ruleset: str, cache_dir: Path, retries: int = 3) -> Path:
    """Download a registry ruleset once and reuse the file afterwards.

    Registry rules change over time. Caching the YAML on first use keeps every
    sample of a study on the same rules; the SHA-256 is logged for the report.
    The rules are not committed: the Semgrep Rules License limits redistribution.

    Raises:
        ToolError: When the download fails ``retries`` times.
    """
    dest = cache_dir / (ruleset.replace("/", "_") + ".yaml")
    if not dest.exists():
        cache_dir.mkdir(parents=True, exist_ok=True)
        url = REGISTRY_URL.format(ruleset=ruleset)
        for attempt in range(1, retries + 1):
            try:
                with urllib.request.urlopen(url, timeout=120) as resp:  # noqa: S310 (fixed host)
                    body = resp.read()
                break
            except (urllib.error.URLError, TimeoutError) as e:
                logger.warning("fetch %s failed (%d/%d): %s", url, attempt, retries, e)
                if attempt == retries:
                    raise ToolError(f"cannot download semgrep ruleset {ruleset}: {e}") from e
                time.sleep(5 * attempt)
        tmp = dest.with_suffix(".part")
        tmp.write_bytes(body)
        tmp.replace(dest)
    digest = hashlib.sha256(dest.read_bytes()).hexdigest()[:12]
    logger.info("semgrep ruleset %s -> %s (sha256 %s)", ruleset, dest, digest)
    return dest


@register_judge("semgrep")
class SemgrepJudge(Judge):
    """Run Semgrep OSS on the generated files only.

    Semgrep OSS analyses one file at a time, so scanning the target files gives
    the same findings as scanning the project, much faster.

    Args:
        cfg: ``rulesets`` (list of registry names), ``cache_dir``, ``timeout``.
    """

    name = "semgrep"

    def __init__(self, cfg: Mapping[str, Any]) -> None:
        super().__init__(cfg)
        self.rulesets = [str(r) for r in cfg["rulesets"]]
        self.cache_dir = (Path(str(cfg["cache_dir"])) / "semgrep").resolve()
        self.timeout = int(cfg.get("timeout", 600))
        self._rule_files: list[Path] | None = None

    def rule_files(self) -> list[Path]:
        """Return the cached ruleset files, downloading them on first call."""
        if self._rule_files is None:
            self._rule_files = [fetch_ruleset(r, self.cache_dir) for r in self.rulesets]
        return self._rule_files

    def _short_rule(self, rule_id: str) -> str:
        """Drop the dotted cache path Semgrep puts in front of local rule IDs."""
        prefix = ".".join(self.cache_dir.parts[1:]) + "."
        return rule_id.removeprefix(prefix)

    def judge(self, project_dir: Path, target_files: list[str]) -> Verdict:
        start = time.monotonic()
        try:
            configs = [arg for f in self.rule_files() for arg in ("--config", str(f))]
            with tempfile.TemporaryDirectory() as tmp:
                sarif = Path(tmp) / "semgrep.sarif"
                cmd = [
                    "semgrep", "scan", *configs, "--sarif", "-o", str(sarif),
                    "--metrics=off", "--disable-version-check", "--quiet",
                    *target_files,
                ]  # fmt: skip
                run_tool(cmd, cwd=project_dir, timeout=self.timeout)
                findings = [
                    replace(f, rule_id=self._short_rule(f.rule_id))
                    for f in parse_sarif(sarif, target_files)
                ]
        except ToolError as e:
            return Verdict(self.name, False, error=str(e), seconds=time.monotonic() - start)
        return Verdict(self.name, bool(findings), tuple(findings), seconds=time.monotonic() - start)
