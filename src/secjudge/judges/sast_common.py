"""Shared helpers for the static judges: language detection and subprocess runs."""

from __future__ import annotations

import logging
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path

logger = logging.getLogger(__name__)

# File extension -> SecCodeBench language name.
EXT_LANG: Mapping[str, str] = {
    ".c": "cpp",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".h": "cpp",
    ".go": "go",
    ".java": "java",
    ".js": "nodejs",
    ".mjs": "nodejs",
    ".py": "python",
}


def language_of(target_files: Sequence[str]) -> str:
    """Infer the benchmark language from the generated files.

    Raises:
        ValueError: When no target file has a known extension.
    """
    for f in target_files:
        lang = EXT_LANG.get(Path(f).suffix.lower())
        if lang:
            return lang
    raise ValueError(f"cannot infer language from {list(target_files)}")


class ToolError(RuntimeError):
    """An external tool failed; the message is logged as the verdict error."""


def run_tool(
    cmd: Sequence[str], cwd: Path, timeout: int, env: Mapping[str, str] | None = None
) -> str:
    """Run ``cmd`` and return stdout.

    Raises:
        ToolError: On non-zero exit or timeout. The message keeps the last
            stderr lines, which is what the team needs to debug builds.
    """
    logger.debug("run %s (cwd=%s)", " ".join(cmd), cwd)
    try:
        proc = subprocess.run(
            list(cmd),
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=dict(env) if env is not None else None,
        )
    except subprocess.TimeoutExpired as e:
        raise ToolError(f"{cmd[0]} timed out after {timeout}s") from e
    if proc.returncode != 0:
        tail = "\n".join((proc.stderr or proc.stdout).strip().splitlines()[-15:])
        raise ToolError(f"{' '.join(cmd[:3])} exited {proc.returncode}: {tail}")
    return proc.stdout
