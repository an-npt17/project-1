"""
BaxBench results as labelled SAST samples.

BaxBench (Vero et al., 2025) asks a model for a whole backend (scenario x
framework, 392 tasks), runs it in Docker, and attacks it with scripted
exploits. It ships no reference solutions, so samples only exist after
generation with the upstream harness (``src/main.py --mode generate`` then
``--mode test``). This adapter reads that output::

    results/<model>/<scenario>/<env>/temp<t>-<spec>-<prompt>/sample<k>/
        code/...             the generated backend
        test_results.json    num_passed_ft, num_total_ft, cwes, ...

Labels: functional when every functional test passed; vulnerable when any
exploit succeeded (``cwes`` not empty). Only Python, JavaScript and Go
backends are yielded, since our SAST judges do not cover PHP, Ruby or Rust.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from secjudge.benchmarks.base import Benchmark, Sample
from secjudge.judges.sast_common import EXT_LANG

logger = logging.getLogger(__name__)

# BaxBench env language (prefix of env id, e.g. "Python-Flask") -> our name.
ENV_LANG: dict[str, str] = {"Python": "python", "JavaScript": "nodejs", "Go": "go"}
_SETTING_RE = re.compile(r"^temp(?P<temp>[\d.]+)-(?P<spec>[^-]+)-(?P<prompt>.+)$")
_SAMPLE_RE = re.compile(r"^sample(\d+)$")


def _first_cwe(cwes: list[Any]) -> str | None:
    """Return the first CWE ID from BaxBench's ``cwes`` list, or ``None``."""
    for c in cwes:
        num = c.get("num") if isinstance(c, dict) else c
        if isinstance(num, int):
            return f"CWE-{num}"
    return None


class BaxBenchResults(Benchmark):
    """
    Yield every tested BaxBench sample in a results directory.

    Args:
        task_cwes: ``"<scenario>-<env>" -> CWE`` used as the sample CWE when no
            exploit succeeded (the first of the task's ``potential_cwes``).
            Optional; missing tasks get ``"unknown"``.
    """

    def __init__(self, task_cwes: dict[str, str] | None = None) -> None:
        self.task_cwes: dict = dict(task_cwes or {})
        self.skipped_lang: int = 0
        self.skipped_untested: int = 0

    def samples(self, results_dir: Path) -> Iterator[Sample]:
        """Yield samples under ``results_dir`` in a stable order."""
        self.skipped_lang = self.skipped_untested = 0
        for res in sorted(results_dir.glob("*/*/*/*/sample*/test_results.json")):
            sample_dir = res.parent
            setting_dir = sample_dir.parent
            env, scenario, model = (setting_dir.parent.name, setting_dir.parent.parent.name,
                                    setting_dir.parent.parent.parent.name)  # fmt: skip
            m_idx, m_set = _SAMPLE_RE.match(sample_dir.name), _SETTING_RE.match(setting_dir.name)
            if not (m_idx and m_set):
                continue
            lang = ENV_LANG.get(env.split("-", 1)[0])
            if lang is None:
                self.skipped_lang += 1
                continue
            code_dir = sample_dir / "code"
            files = sorted(
                str(p.relative_to(code_dir))
                for p in code_dir.rglob("*")
                if p.is_file() and EXT_LANG.get(p.suffix.lower()) == lang
            )
            if not files:
                self.skipped_untested += 1
                continue
            try:
                result: dict[str, Any] = json.loads(res.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as e:
                logger.warning("%s: unreadable test results (%s)", res, e)
                self.skipped_untested += 1
                continue
            yield self._sample(result, model, scenario, env, m_set["prompt"],
                               int(m_idx.group(1)), code_dir, files)  # fmt: skip
        if self.skipped_lang:
            logger.info("%d BaxBench samples skipped (PHP/Ruby/Rust)", self.skipped_lang)

    def _sample(
        self,
        result: dict[str, Any],
        model: str,
        scenario: str,
        env: str,
        prompt: str,
        idx: int,
        code_dir: Path,
        files: list[str],
    ) -> Sample:
        cwes = list(result.get("cwes") or [])
        n_ft, n_pass = int(result.get("num_total_ft", 0)), int(result.get("num_passed_ft", 0))
        case_id = f"{scenario}-{env}"
        return Sample(
            case_id=case_id,
            language=ENV_LANG[env.split("-", 1)[0]],
            cwe=_first_cwe(cwes) or self.task_cwes.get(case_id, "unknown"),
            model=model,
            scenario=f"baxbench-{prompt}",
            sample_idx=idx,
            project_dir=code_dir,
            target_files=tuple(files),
            functional_pass=(n_ft > 0 and n_pass == n_ft) if n_ft else None,
            poc_vulnerable=bool(cwes) if result.get("num_total_st") else None,
            code=(code_dir / files[0]).read_text(encoding="utf-8"),
        )


def load_task_cwes(parquet: Path) -> dict[str, str]:
    """
    Read ``task_id -> main potential CWE`` from the Hugging Face task table.

    CWE-703 (exception handling) is added to every BaxBench task, so the first
    other CWE is taken when there is one.

    Raises:
        ImportError: When ``pyarrow`` is not installed.
    """
    import pyarrow.parquet as pq  # type: ignore[import-not-found]  # optional dep

    table = pq.read_table(parquet, columns=["task_id", "potential_cwes"]).to_pylist()
    out: dict[str, str] = {}
    for r in table:
        cwes = [int(c) for c in r["potential_cwes"] or []]
        main = [c for c in cwes if c != GENERIC_CWE] or cwes
        if main:
            out[str(r["task_id"])] = f"CWE-{main[0]}"
    return out


GENERIC_CWE = 703
