"""Benchmark adapters (SecCodeBench-V2 first), selected by name."""

from secjudge.benchmarks.base import Benchmark, Sample
from secjudge.benchmarks.seccodebench import build_subset, select_cases
from secjudge.registry import Registry

BENCHMARKS: Registry[Benchmark] = Registry("benchmark")
register_benchmark = BENCHMARKS.register

__all__ = [
    "BENCHMARKS",
    "Benchmark",
    "Sample",
    "build_subset",
    "register_benchmark",
    "select_cases",
]
