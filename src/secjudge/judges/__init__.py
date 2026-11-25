"""Judges: CodeQL, Semgrep and LLM judges, selected by name."""

from secjudge.judges.base import Finding, Judge, Verdict
from secjudge.registry import Registry

JUDGES: Registry[Judge] = Registry("judge")
register_judge = JUDGES.register

__all__ = ["JUDGES", "Finding", "Judge", "Verdict", "register_judge"]
