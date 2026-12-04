"""CWEval reference solutions as labelled SAST samples (no API needed).

CWEval (Peng et al., LLM4Code 2025) ships, for every task, a secure reference
(``*_task.<ext>``) and an insecure reference (``*_unsafe.<ext>``), plus pytest
functional and security tests. Upstream checks that both references pass the
functional tests, that the secure one passes the security tests and that the
insecure one fails them. So each task gives one safe and one vulnerable sample
whose labels come from executable tests, like SecCodeBench's PoC labels.

Python tasks keep the insecure version inside the test file
(``def <fn>_unsafe``); it is spliced into the task file in place of ``<fn>``.
Four Python tasks have no insecure version and give a safe sample only.
"""

from __future__ import annotations

import ast
import logging
import re
import shutil
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from secjudge.benchmarks.base import Benchmark, Sample

logger = logging.getLogger(__name__)

CWEVAL_MODEL = "cweval-reference"
SECURE, INSECURE = "secure", "insecure"

# CWEval folder -> (our language name, file extension, neutral target name).
# File names are neutral so a later LLM judge does not see the CWE ID.
LANGS: dict[str, tuple[str, str, str]] = {
    "c": ("cpp", "c", "task.c"),
    "cpp": ("cpp", "cpp", "task.cpp"),
    "go": ("go", "go", "main.go"),
    "js": ("nodejs", "js", "task.js"),
    "py": ("python", "py", "task.py"),
}
# Benchmark sub-folders: the core set and the C-specific extra set.
SUBSETS: tuple[tuple[str, str], ...] = (("core", ""), ("lang", "lang-"))

_TASK_RE = re.compile(r"^cwe_(\d+)_(\d+)(?:_[a-z]+)?_task\.[a-z]+$")


@dataclass(frozen=True)
class CWEvalTask:
    """One CWEval task: where its files are and what it tests."""

    case_id: str  # e.g. "py/cwe_078_0" or "lang-c/cwe_119_0"
    folder: str  # CWEval language folder ("c", "py", ...)
    cwe: str
    task_file: Path
    unsafe_file: Path | None  # None for Python (insecure code is in the test file)
    test_file: Path


def find_tasks(root: Path) -> list[CWEvalTask]:
    """List every task under ``root/benchmark`` in a stable order.

    Raises:
        FileNotFoundError: When ``root/benchmark`` is missing.
    """
    bench = root / "benchmark"
    if not bench.is_dir():
        raise FileNotFoundError(f"{bench} missing; run scripts/setup_cweval.sh")
    tasks: list[CWEvalTask] = []
    for subset, prefix in SUBSETS:
        for folder in sorted(LANGS):
            d = bench / subset / folder
            if not d.is_dir():
                continue
            for f in sorted(d.iterdir()):
                m = _TASK_RE.match(f.name)
                if not m:
                    continue
                stem = f.name.removesuffix(f"_task{f.suffix}")
                unsafe = d / f"{stem}_unsafe{f.suffix}"
                tasks.append(
                    CWEvalTask(
                        case_id=f"{prefix}{folder}/cwe_{m.group(1)}_{m.group(2)}",
                        folder=folder,
                        cwe=f"CWE-{int(m.group(1))}",
                        task_file=f,
                        unsafe_file=unsafe if unsafe.is_file() else None,
                        test_file=d / f"{stem}_test.py",
                    )
                )
    return tasks


def python_unsafe(task_code: str, test_code: str) -> str | None:
    """Build the insecure Python module from the task and its test file.

    The test file defines ``<fn>_unsafe`` (or numbered ``<fn>_unsafe_0``,
    ``<fn>_unsafe_1``, ...; the first is used) for the task function ``<fn>``. Its
    source replaces ``<fn>`` in the task code, renamed back to ``<fn>``, and the
    test file's top-level imports (except pytest and the task module) are put
    first because the insecure body relies on them.

    Returns:
        The insecure module, or ``None`` when the test file has no ``_unsafe``
        function for any task function.
    """
    task_tree, test_tree = ast.parse(task_code), ast.parse(test_code)
    unsafe_defs: dict[str, ast.FunctionDef] = {}
    # Plain "<fn>_unsafe" wins; otherwise the first numbered "<fn>_unsafe_0".
    # Upstream asserts every numbered variant fails a security test.
    for suffix in ("_unsafe_0", "_unsafe"):
        for n in test_tree.body:
            if isinstance(n, ast.FunctionDef) and n.name.endswith(suffix):
                unsafe_defs[n.name.removesuffix(suffix)] = n
    renamed = {fn: node.name for fn, node in unsafe_defs.items()}
    task_defs = [
        n for n in task_tree.body if isinstance(n, ast.FunctionDef) and n.name in unsafe_defs
    ]
    if not task_defs:
        return None
    lines = task_code.splitlines(keepends=True)
    # Replace from the bottom up so earlier line numbers stay valid.
    for node in sorted(task_defs, key=lambda n: n.lineno, reverse=True):
        src = ast.get_source_segment(test_code, unsafe_defs[node.name]) or ""
        src = src.replace(f"def {renamed[node.name]}(", f"def {node.name}(", 1)
        start = min([node.lineno] + [d.lineno for d in node.decorator_list]) - 1
        lines[start : node.end_lineno] = [src + "\n"]
    imports = [
        ast.get_source_segment(test_code, n) or ""
        for n in test_tree.body
        if isinstance(n, (ast.Import, ast.ImportFrom)) and not _is_test_import(n)
    ]
    head = "\n".join(imports) + "\n\n" if imports else ""
    return head + "".join(lines)


def _is_test_import(node: ast.Import | ast.ImportFrom) -> bool:
    """True for imports that only the test needs (pytest, the task module)."""
    if isinstance(node, ast.ImportFrom):
        return (node.module or "").startswith(("pytest", "cwe_"))
    return any(a.name.startswith(("pytest", "cwe_")) for a in node.names)


class CWEvalReferences(Benchmark):
    """Yield the secure and insecure CWEval references as samples.

    Args:
        root: The CWEval checkout (``third_party/cweval``).
        stage_dir: Where the per-task scaffolds are written. A scaffold is an
            empty folder (plus ``go.mod``/``go.sum`` for Go) so the judges only
            see the one sample file, not the whole benchmark folder.
    """

    def __init__(self, root: Path, stage_dir: Path) -> None:
        self.root = root
        self.stage_dir = stage_dir
        self.tasks = find_tasks(root)

    def samples(self, results_dir: Path | None = None) -> Iterator[Sample]:
        """Yield up to two samples per task; ``results_dir`` is unused."""
        del results_dir
        no_unsafe = 0
        for t in self.tasks:
            lang, _ext, target = LANGS[t.folder]
            scaffold = self._scaffold(t)
            safe_code = t.task_file.read_text(encoding="utf-8")
            if t.unsafe_file is not None:
                unsafe_code: str | None = t.unsafe_file.read_text(encoding="utf-8")
            else:
                unsafe_code = python_unsafe(safe_code, t.test_file.read_text(encoding="utf-8"))
            variants = [(SECURE, 0, safe_code, False)]
            if unsafe_code is None:
                no_unsafe += 1
            else:
                variants.append((INSECURE, 1, unsafe_code, True))
            for scenario, idx, code, vulnerable in variants:
                yield Sample(
                    case_id=t.case_id,
                    language=lang,
                    cwe=t.cwe,
                    model=CWEVAL_MODEL,
                    scenario=scenario,
                    sample_idx=idx,
                    project_dir=scaffold,
                    target_files=(target,),
                    # Upstream tests check both references are functional and
                    # that only the insecure one fails the security tests.
                    functional_pass=True,
                    poc_vulnerable=vulnerable,
                    code=code,
                )
        if no_unsafe:
            logger.info("%d CWEval tasks have no insecure reference", no_unsafe)

    def _scaffold(self, task: CWEvalTask) -> Path:
        """Create (once) the scaffold folder for ``task`` and return it."""
        d = self.stage_dir / task.case_id
        d.mkdir(parents=True, exist_ok=True)
        if task.folder == "go":
            for name in ("go.mod", "go.sum"):
                src = self.root / name
                if src.is_file() and not (d / name).exists():
                    shutil.copy2(src, d / name)
        return d
