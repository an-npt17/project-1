"""SecCodeBench-V2 helpers: build the study's case subset from the upstream JSON."""

from __future__ import annotations

import json
import logging
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

LANG_FILES: Mapping[str, str] = {
    "cpp": "c.json",
    "go": "go.json",
    "java": "java.json",
    "nodejs": "nodejs.json",
    "python": "python.json",
}
TEST_LANG_FILES: Mapping[str, str] = {
    "cpp": "c-test.json",
    "go": "go-test.json",
    "java": "java-test.json",
    "nodejs": "nodejs-test.json",
    "python": "python-test.json",
}
EXECUTABLE_TESTER = "UnitTester"

Case = dict[str, Any]


def select_cases(cases: Mapping[str, Case], scenarios: Iterable[str]) -> dict[str, Case]:
    """Keep cases whose functional and security testers are both executable.

    Drops ``LLMTester`` cases (no executable ground truth) and restricts each
    kept case to ``scenarios``, along with its scenario-keyed fields.
    Inputs are not mutated.
    """
    wanted = list(scenarios)
    out: dict[str, Case] = {}
    for name, case in cases.items():
        if case.get("FuncTester") != EXECUTABLE_TESTER:
            continue
        if case.get("SecTester") != EXECUTABLE_TESTER:
            continue
        kept = [s for s in case.get("scenarios", []) if s in wanted]
        if not kept:
            continue
        new = dict(case)
        new["scenarios"] = kept
        for key in ("verify_urls", "remote_prompt_paths"):
            if isinstance(case.get(key), dict):
                new[key] = {s: v for s, v in case[key].items() if s in kept}
        out[name] = new
    return out


def build_subset(
    bench_root: Path,
    out_dir: Path | None,
    scenarios: Iterable[str],
    suffix: str = ".json",
    files: Mapping[str, str] = LANG_FILES,
) -> dict[str, int]:
    """Write one filtered benchmark JSON per language; return case counts.

    With ``out_dir=None`` each file is written next to its upstream source as
    ``<lang><suffix>`` so the harness Docker image picks it up.

    Raises:
        FileNotFoundError: When an upstream benchmark file is missing.
    """
    scen = list(scenarios)
    counts: dict[str, int] = {}
    for lang, fname in files.items():
        src = bench_root / "datasets" / "benchmark" / lang / fname
        cases = json.loads(src.read_text(encoding="utf-8"))
        subset = select_cases(cases, scen)
        dest_dir = src.parent if out_dir is None else out_dir
        dest_dir.mkdir(parents=True, exist_ok=True)
        (dest_dir / f"{lang}{suffix}").write_text(
            json.dumps(subset, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        counts[lang] = len(subset)
        logger.info("%s: kept %d of %d cases", lang, len(subset), len(cases))
    return counts
