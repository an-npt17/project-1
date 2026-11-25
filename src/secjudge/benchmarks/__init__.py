"""Benchmark adapters (SecCodeBench-V2 first), selected by name."""

from secjudge.benchmarks.base import Benchmark, Sample
from secjudge.registry import Registry

BENCHMARKS: Registry[Benchmark] = Registry("benchmark")
register_benchmark = BENCHMARKS.register

__all__ = ["BENCHMARKS", "Benchmark", "Sample", "register_benchmark"]
