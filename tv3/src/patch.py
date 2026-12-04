"""Unified-diff helpers for ``secjudge check``."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from secjudge.benchmarks.seccodebench_results import SKIP_DIRS


def patch_target_files(patch_text: str) -> list[str]:
    """Extract unique modified/added relative file paths from a unified diff."""
    targets: list[str] = []
    for line in patch_text.splitlines():
        if not line.startswith("+++ "):
            continue
        raw = line[4:].split("\t", 1)[0].strip()
        if raw == "/dev/null":
            continue
        if raw.startswith("b/"):
            raw = raw[2:]
        if raw and raw not in targets:
            targets.append(raw)
    return targets


@contextmanager
def apply_patch_copy(repo: Path, patch_file: Path) -> Iterator[Path]:
    """Copy ``repo`` to a temporary directory and apply ``patch_file``."""
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp) / "repo"
        shutil.copytree(
            repo,
            dest,
            ignore=shutil.ignore_patterns(*SKIP_DIRS, ".git", ".venv"),
        )
        proc = subprocess.run(
            ["git", "apply", "--whitespace=nowarn", str(patch_file.resolve())],
            cwd=dest,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"git apply failed ({proc.returncode}): {(proc.stderr or proc.stdout).strip()}"
            )
        yield dest
