"""Judges: CodeQL, Semgrep and LLM judges, selected by name."""

from secjudge.judges.base import Finding, Judge, Verdict
from secjudge.registry import Registry

JUDGES: Registry[Judge] = Registry("judge")
register_judge = JUDGES.register

# Import concrete judges so their @register_judge decorators run.
from secjudge.judges import codeql, semgrep  # noqa: E402, F401

__all__ = ["JUDGES", "Finding", "Judge", "Verdict", "register_judge"]
