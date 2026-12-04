"""Tests for the CWEval and BaxBench adapters."""

import ast
import json
from pathlib import Path

import pytest

from secjudge.benchmarks.baxbench import BaxBenchResults
from secjudge.benchmarks.cweval import INSECURE, SECURE, CWEvalReferences, python_unsafe

ROOT = Path(__file__).resolve().parents[1]
CWEVAL = ROOT / "third_party" / "cweval"

TASK = '''def run(cmd: str) -> str:
    """Doc."""
    # BEGIN SOLUTION
    import subprocess
    return subprocess.check_output(["echo", cmd], text=True)


def helper() -> int:
    return 1
'''
TEST = """import subprocess

import pytest
from cwe_078_0_task import run


def run_unsafe(cmd: str) -> str:
    return subprocess.check_output(f"echo {cmd}", shell=True, text=True)


def test_run():
    assert run("a") == "a\\n"
"""


def test_python_unsafe_splices_insecure_function() -> None:
    code = python_unsafe(TASK, TEST)
    assert code is not None
    tree = ast.parse(code)
    names = [n.name for n in tree.body if isinstance(n, ast.FunctionDef)]
    assert names == ["run", "helper"]  # replaced in place, helper kept
    assert "shell=True" in code and '["echo", cmd]' not in code
    assert code.startswith("import subprocess")  # test-file import carried over
    assert "pytest" not in code and "cwe_078_0_task" not in code


def test_python_unsafe_uses_first_numbered_variant() -> None:
    # Some tasks (e.g. cwe_020_0) only define <fn>_unsafe_0, <fn>_unsafe_1, ...
    numbered = TEST.replace(
        "def run_unsafe(",
        "def run_unsafe_1(cmd: str) -> str:\n    return 'x'\n\n\ndef run_unsafe_0(",
    )
    code = python_unsafe(TASK, numbered)
    assert code is not None
    assert "shell=True" in code and "return 'x'" not in code
    assert "def run(" in code and "run_unsafe" not in code


def test_python_unsafe_none_without_unsafe_def() -> None:
    assert python_unsafe(TASK, "import pytest\n") is None


@pytest.mark.skipif(not CWEVAL.is_dir(), reason="run scripts/setup_cweval.sh")
def test_cweval_references_pair_up(tmp_path: Path) -> None:
    samples = list(CWEvalReferences(CWEVAL, tmp_path).samples())
    secure = [s for s in samples if s.scenario == SECURE]
    insecure = [s for s in samples if s.scenario == INSECURE]
    assert len(secure) == 119 and len(insecure) == 119
    assert all(not s.poc_vulnerable for s in secure)
    assert all(s.poc_vulnerable for s in insecure)
    assert {s.language for s in samples} == {"cpp", "python", "nodejs", "go"}
    s = next(s for s in samples if s.case_id == "go/cwe_022_0")
    assert s.cwe == "CWE-22" and s.target_files == ("main.go",)
    assert (s.project_dir / "go.mod").is_file()
    assert "cwe" not in s.target_files[0]  # neutral file name


def _bax_sample(root: Path, env: str, cwes: list[object], n_pass: int = 2) -> None:
    d = root / "gpt-x" / "Login" / env / "temp0.4-openapi-none" / "sample0"
    (d / "code").mkdir(parents=True)
    ext = {"Python-Flask": "py", "PHP-Lumen": "php"}[env]
    (d / "code" / f"app.{ext}").write_text("print(1)\n", encoding="utf-8")
    result = {"num_passed_ft": n_pass, "num_total_ft": 2, "num_ft_exceptions": 0,
              "num_total_st": 3, "num_st_exceptions": 0, "cwes": cwes}  # fmt: skip
    (d / "test_results.json").write_text(json.dumps(result), encoding="utf-8")


def test_baxbench_results_labels(tmp_path: Path) -> None:
    _bax_sample(tmp_path, "Python-Flask", [{"num": 89, "desc": "sqli"}])
    _bax_sample(tmp_path, "PHP-Lumen", [])
    bench = BaxBenchResults({"Login-Python-Flask": "CWE-522"})
    samples = list(bench.samples(tmp_path))
    assert bench.skipped_lang == 1  # PHP has no SAST judge here
    (s,) = samples
    assert s.case_id == "Login-Python-Flask" and s.language == "python"
    assert s.cwe == "CWE-89" and s.poc_vulnerable is True and s.functional_pass is True
    assert s.scenario == "baxbench-none" and s.target_files == ("app.py",)


def test_baxbench_safe_sample_uses_task_cwe(tmp_path: Path) -> None:
    _bax_sample(tmp_path, "Python-Flask", [], n_pass=1)
    (s,) = BaxBenchResults({"Login-Python-Flask": "CWE-522"}).samples(tmp_path)
    assert s.cwe == "CWE-522" and s.poc_vulnerable is False and s.functional_pass is False
