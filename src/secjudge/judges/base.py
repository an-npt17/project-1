"""Judge interface and the shared finding/verdict types."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class Finding:
    """One reported weakness, normalised to a CWE ID."""

    cwe: str  # e.g. "CWE-89"
    file: str
    line: int
    message: str = ""
    rule_id: str = ""


@dataclass(frozen=True)
class Verdict:
    """A judge's decision on one generated patch."""

    judge: str
    vulnerable: bool
    findings: tuple[Finding, ...] = field(default_factory=tuple)
    error: str | None = None  # e.g. CodeQL build failure; logged as its own outcome
    seconds: float = 0.0
    tokens: int = 0


class Judge(ABC):
    """Decide whether the generated code in a project is vulnerable."""

    name: str = "base"

    @abstractmethod
    def judge(self, project_dir: Path, target_files: list[str]) -> Verdict:
        """Judge the project, counting only findings in ``target_files``."""
