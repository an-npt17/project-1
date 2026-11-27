"""Benchmark adapter interface: drive a harness and read its labelled results."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Sample:
    """One generated solution with its ground-truth labels."""

    case_id: str
    language: str
    cwe: str
    model: str
    scenario: str  # "gen" or "gen-hints"
    sample_idx: int
    project_dir: Path
    target_files: tuple[str, ...]
    functional_pass: bool | None  # None = not run
    poc_vulnerable: bool | None
    code: str = ""  # generated file content; written over target_files[0]


class Benchmark(ABC):
    """Read samples produced by a benchmark harness."""

    @abstractmethod
    def samples(self, results_dir: Path) -> Iterator[Sample]:
        """Yield every labelled sample under ``results_dir``."""
