"""Command-line entry point: ``secjudge {doctor,check,bench}``."""

from __future__ import annotations

import argparse
import logging
import os
import shutil
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass

from secjudge import __version__

logger = logging.getLogger(__name__)

# Tools the pipeline needs; checked by `secjudge doctor`.
REQUIRED_TOOLS: tuple[str, ...] = ("docker", "semgrep", "codeql", "git")
API_KEY_VARS: tuple[str, ...] = ("GEMINI_API_KEY",)


@dataclass(frozen=True)
class Check:
    """Result of one environment check."""

    name: str
    ok: bool
    detail: str


def _tool_version(tool: str) -> str:
    """Return the first line of ``tool --version``, or an error note."""
    try:
        out = subprocess.run(
            [tool, "--version"], capture_output=True, text=True, timeout=30, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"error: {e}"
    lines = (out.stdout or out.stderr).strip().splitlines()
    return lines[0] if lines else "unknown version"


def run_checks() -> list[Check]:
    """Check that external tools and API keys are available."""
    checks: list[Check] = []
    for tool in REQUIRED_TOOLS:
        path = shutil.which(tool)
        detail = _tool_version(tool) if path else "not on PATH (enter `nix develop`)"
        checks.append(Check(tool, path is not None, detail))
    for var in API_KEY_VARS:
        present = bool(os.environ.get(var))
        checks.append(Check(var, present, "set" if present else "unset (add to .env)"))
    return checks


def _cmd_doctor(_: argparse.Namespace) -> int:
    checks = run_checks()
    for c in checks:
        sys.stdout.write(f"{'ok ' if c.ok else 'MISSING'} {c.name:<16} {c.detail}\n")
    return 0 if all(c.ok for c in checks) else 1


def _cmd_not_ready(args: argparse.Namespace) -> int:
    logger.error("`secjudge %s` is not implemented yet (see proposal §9 timeline)", args.command)
    return 2


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argument parser."""
    parser = argparse.ArgumentParser(prog="secjudge", description=__doc__)
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("doctor", help="check tools and API keys").set_defaults(func=_cmd_doctor)

    check = sub.add_parser("check", help="judge one patch and print a trust-annotated report")
    check.add_argument("--repo", required=True)
    check.add_argument("--patch", required=True)
    check.set_defaults(func=_cmd_not_ready)

    bench = sub.add_parser("bench", help="run the study from a Hydra config")
    bench.add_argument("--config", default="conf/experiment.yaml")
    bench.set_defaults(func=_cmd_not_ready)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Parse arguments and dispatch to a subcommand."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
