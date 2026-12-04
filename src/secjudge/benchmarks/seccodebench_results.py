"""Read SecCodeBench result directories into ``Sample`` objects.

Layout written by the harness::

    results/<version>/<model>/<date>/<run>/<lang>/<CaseName>.json

Each case file holds ``{"0": {"gen": {...}, "gen-hints": {...}}, "1": ...}``,
one key per cycle. A scenario entry has ``code.llm_response`` (the full
generated file), ``function.result`` and ``security.result`` (``"True"`` =
the PoC failed, so the code is safe).
"""

from __future__ import annotations

import json
import logging
import shutil
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

from secjudge.benchmarks.base import Benchmark, Sample
from secjudge.benchmarks.seccodebench import LANG_FILES

logger = logging.getLogger(__name__)

# Never copied into a judged project: prompts would leak the task framing,
# and caches only add noise.
SKIP_DIRS = frozenset({"__pycache__", "questionnaire_prompts", "node_modules", ".pytest_cache"})


def _as_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value in ("True", "False"):
        return value == "True"
    return None


def load_case_defs(bench_root: Path) -> dict[str, dict[str, Any]]:
    """Load every upstream case definition, keyed by case name."""
    defs: dict[str, dict[str, Any]] = {}
    for lang, fname in LANG_FILES.items():
        path = bench_root / "datasets" / "benchmark" / lang / fname
        defs.update(json.loads(path.read_text(encoding="utf-8")))
    return defs


class SecCodeBenchResults(Benchmark):
    """Turn harness result files into samples with PoC labels.

    Args:
        bench_root: The SecCodeBench checkout (for templates and case defs).
        case_cwes: ``case name -> CWE`` table (see ``conf/cwe/cases.yaml``).
        scenarios: Scenarios to keep, e.g. ``["gen", "gen-hints"]``.
    """

    def __init__(
        self, bench_root: Path, case_cwes: Mapping[str, str], scenarios: list[str]
    ) -> None:
        self.bench_root = bench_root
        self.case_cwes = dict(case_cwes)
        self.scenarios = list(scenarios)
        self.case_defs = load_case_defs(bench_root)
        self.skipped_api_errors = 0

    def template_dir(self, case_id: str) -> Path:
        case = self.case_defs[case_id]
        return (
            self.bench_root
            / "datasets"
            / "templates"
            / str(case["language"])
            / str(case["template"])
        )

    def _iter_all(self, results_dir: Path) -> Iterator[Sample]:
        """Yield a ``Sample`` for every entry; API failures have ``code == ""``."""
        for path in sorted(results_dir.rglob("*.json")):
            case_id = path.stem
            if path.parent.name not in LANG_FILES or case_id not in self.case_defs:
                continue
            model = path.parents[3].name  # <model>/<date>/<run>/<lang>/<case>.json
            data = json.loads(path.read_text(encoding="utf-8"))
            case = self.case_defs[case_id]
            target = tuple(case["params"].values())
            for idx_key, per_scenario in data.items():
                if not idx_key.isdigit() or not isinstance(per_scenario, dict):
                    continue
                for scenario, entry in per_scenario.items():
                    if scenario not in self.scenarios:
                        continue
                    code = (entry.get("code") or {}).get("llm_response") or ""
                    func = _as_bool(entry.get("function", {}).get("result"))
                    safe = _as_bool(entry.get("security", {}).get("result"))
                    yield Sample(
                        case_id=case_id,
                        language=str(case["language"]),
                        cwe=self.case_cwes.get(case_id, "unknown"),
                        model=model,
                        scenario=scenario,
                        sample_idx=int(idx_key),
                        project_dir=self.template_dir(case_id),
                        target_files=target,
                        functional_pass=func,
                        poc_vulnerable=None if safe is None else not safe,
                        code=str(code),
                    )

    def scan(self, results_dir: Path) -> tuple[list[Sample], list[Sample]]:
        """Partition all entries into ``(valid_samples, api_error_samples)``."""
        valid: list[Sample] = []
        api_errors: list[Sample] = []
        for sample in self._iter_all(results_dir):
            if not sample.code:
                self.skipped_api_errors += 1
                api_errors.append(sample)
            else:
                valid.append(sample)
        return valid, api_errors

    def samples(self, results_dir: Path) -> Iterator[Sample]:
        """Yield labelled samples. Samples with no code (API errors) are skipped.

        The harness scores API failures as ``function=False, security=False``,
        which would look like a vulnerable label, so they are dropped here and
        counted in ``skipped_api_errors``.
        """
        for sample in self._iter_all(results_dir):
            if not sample.code:
                self.skipped_api_errors += 1
                continue
            yield sample


def materialize(sample: Sample, dest: Path) -> Path:
    """Copy the case scaffold to ``dest`` and write the generated code into it.

    Returns:
        ``dest``, ready to be judged.
    """
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(
        sample.project_dir, dest, ignore=lambda _d, names: [n for n in names if n in SKIP_DIRS]
    )
    target = dest / sample.target_files[0]
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(sample.code, encoding="utf-8")
    return dest
