"""Judge interface and the shared finding/verdict types."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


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
    # Benchmark languages the judge supports; None means every language.
    # Specialist tools (Bandit, gosec, ...) and ESBMC set this, and the runner
    # writes no row for other languages instead of a fake "safe" verdict.
    languages: frozenset[str] | None = None

    def __init__(self, cfg: Mapping[str, Any]) -> None:
        """Build the judge from its config section (``conf/judges/*.yaml``)."""
        self.cfg = cfg

    def applies_to(self, language: str) -> bool:
        """True when the judge supports samples in ``language``."""
        return self.languages is None or language in self.languages

    @abstractmethod
    def judge(self, project_dir: Path, target_files: list[str]) -> Verdict:
        """Judge the project, counting only findings in ``target_files``."""
